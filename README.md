# RelayMap

> **Public pilot, not a release.** Try the [offline evidence lab](docs/evidence-lab.md)
> first. It uses a fictional network and needs no device credentials. See
> [pilot scope and limitations](SOURCE-PROVENANCE.md) before using real data.

Collect read-only network evidence from devices and controllers. Review the exact operations before connecting, follow collection progress, then open a local report and trace findings to the saved responses.

[Start a collection](docs/operator.md) · [Command and field sources](docs/command-sources.md) · [Device profiles](#choose-a-collection-profile) · [Windows build](windows/README.md) · [All examples](#examples-by-workflow)

**Status** — Independent implementation tested with public parser fixtures, saved exports and local SSH and TLS simulators. Physical-device compatibility, production scale and full IP Fabric parity remain unverified.

## Replay a saved IP Fabric snapshot

Choose **IP Fabric archives** to inspect one local TAR file or compare two exports. The [archive guide](docs/archives.md) explains supported layouts, privacy settings and verification. No appliance login is required. The reader never executes a saved command.

**New in 0.37.** In **Coverage → Results by reader**, open a count to see which requests produced rows, printed zero, stated an absence or were withheld. Follow a [Cisco archive result](docs/archive-outcomes.md) back to its evidence, including [BGP advertisements](docs/recorded-advertised.md), [LDP and forwarding tables](docs/recorded-ldp.md) and [UDLD port status](docs/recorded-udld.md). These readers work on saved replies.

The three opt-in [IOS health readers](docs/ios-health.md) also work with individual response files and reviewed SSH sessions. Existing inventories keep their defaults. Try **IOS health demo → Run example** in Windows or follow the [offline exercise](examples/ios-health/README.md).

Try **IP Fabric archives → Offline archive example → Run example** in Windows, or use the terminal from a checkout.

```powershell
uv run --locked relaymap archive demo --out runs/archives
Invoke-Item -LiteralPath .\runs\archives\comparison\report.html
```

The example returns 2 for the deliberate gaps. **Withheld** opens a blank port response. **Changes** keeps both attempts at a VLAN request. **Topology** traces a new reciprocal observation to the recorded neighbor rows. Of 20 approved table positions, the example restores 17 for a local files job and prepares the remaining three for separate review.


**Replaying older evidence.** Keep each review with its original application and input files. Archive receipts cover generated output down to individual bytes. Rebuild in a new directory to compare versions. Current parsing and eligibility checks can also change the interpretation of a historical snapshot.

## Check the command coverage

Choose **Command sources → Family coverage** in the offline source browser. Across 23 public IP Fabric 8.2.0 family pages, 220 of 1,719 distinct family and CLI text pairs match a fixed RelayMap operation. This measures literal overlap. The [family report](docs/family-coverage.md) explains both sides of the comparison and links to each source.

Choose **IP interface demo** to [compare two Cisco interface displays](docs/ip-interfaces.md). The example shows a VRF, primary address and protocol disagreement. Read the [import limitations](docs/ip-interfaces.md#review-before-collection) before interpreting file-based records.

## Collect the missing tables

Open **Missing tables → Three-request example**. The six-device simulation starts with two gaps in 51 tables. One shared LLDP request can qualify both target devices. Inspect the [follow-up guide](docs/gaps.md) to see what happens when that observation is missing.

```powershell
uv run --locked relaymap gaps demo --out runs/gaps
Invoke-Item -LiteralPath .\runs\gaps\compared\report.html
Invoke-Item -LiteralPath .\runs\gaps\withheld\report.html
```

This local example returns 2 because the second scenario deliberately leaves both gaps unresolved. The program can also generate a smaller job from your own checked snapshot. It never starts a live follow-up automatically.


## Try a mixed collection offline

In Windows open `RelayMap.exe` and choose **Mixed collection → Selected-source example → Run example**. From a checkout with [uv](https://docs.astral.sh/uv/) installed, use a fresh destination.

```powershell
uv run --locked relaymap batch repeat-demo --out runs/repeat
Invoke-Item -LiteralPath .\runs\repeat\selected\report.html
```

The example takes a Junos chassis inventory, a Cisco ACI export and Cisco forwarding responses. Two device inputs are initially missing. Once the files arrive, only the selected device jobs run again. Select **Forwarding** to see which table became available and which reply is still incomplete. The example intentionally returns **exit code 2**. It needs no appliance, credentials or production data.


[Repeat selected sources](docs/repeat.md) · [Build a mixed batch](docs/batch.md) · [Follow collection activity](docs/activity.md) · [Open the four-source example](examples/batch/demo.batch.json) · [Recover an interrupted collection](docs/recovery.md)

| What to check | Where to look |
| --- | --- |
| Do routes and forwarding entries agree? | In the [Cisco forwarding example](docs/forwarding.md), compare `198.51.100.5` and `198.51.100.221` on **distribution**. Check each next hop and both slot observations. |
| Do both ends of a link agree? | [Junos Virtual Chassis](docs/junos-chassis.md) shows two member links and a port-state conflict. [Cisco access](docs/campus-access.md) shows a connected port that is also reported disabled. |
| Which records support an endpoint or link? | Trace an [APIC endpoint](docs/apic.md) to the original objects or inspect a [Catalyst Center link](docs/catalyst-center.md) against interface owners. |
| Can I bound a collection? | Review [route counts](docs/route-limits.md), [IOS XR routing instances](docs/ios-xr.md) and [session limits](docs/session-limits.md) before collection. |

## Try the offline campus

On Windows, open the unpacked `RelayMap.exe`, choose **Campus demo** and click **Run demo**. The desktop launcher also opens existing snapshots, imports response folders and previews the live SSH or HTTPS plan before connecting. The [Windows build instructions](windows/README.md) explain how to create the portable folder from source.

For the smaller, single-snapshot example, run these commands from a checkout. The demo reads only local files.

```powershell
uv sync --locked
uv run --locked relaymap import examples/demo/inventory.json examples/demo/responses --out runs/campus
Invoke-Item -LiteralPath .\runs\campus\report.html
```

The [simulated campus](examples/demo/README.md) deliberately returns **exit code 2**. It supplies 19 of 20 requested responses. Open **Collection gaps** to see the missing ARP file, **Topology** to inspect three pairs of LLDP reports, or **Search data** to trace a value back to a parsed row. The report works offline.


```powershell
uv run --locked relaymap replay runs/campus
uv run --locked relaymap locate runs/campus 192.0.2.13
uv run --locked relaymap find runs/campus floor-03
```

In this example, replay and both lookups return 2. The IP lookup finds one ARP observation with no MAC-table or port confirmation. The name search returns two hits and reports the missing ARP input on `floor-03`. Partial evidence cannot identify a physical attachment.

## Choose a source

| Input | Where to start |
| --- | --- |
| Direct devices | [Prepare an inventory](docs/operator.md), [choose read-only commands](docs/catalog.md) and review [SSH settings](docs/sessions.md) or [NX-API and eAPI](docs/vendor-api.md). |
| Controllers | Review one [Cisco APIC](docs/apic.md), [Cisco Catalyst Center](docs/catalyst-center.md), [SD-WAN Manager](docs/manager.md) or [Meraki Dashboard](docs/meraki.md) selection. Start with the file examples. |
| Saved responses | [Import indexed Cisco toolkit captures](docs/toolkit.md), read local response files or [compare IP Fabric exports](docs/reference.md). |
| Independent sites | [Issue a site plan](docs/sites.md) or combine named snapshots. Reused addresses stay separate. |

The template catalog has 245 fixed platform and dataset combinations across 22 device profiles. Seven additional selections cover [IOS health](docs/ios-health.md) and [Junos chassis](docs/junos-chassis.md). They add six operations and an alternate reader for the Junos version request. RelayMap also supports [named VRF routes](docs/routing-scopes.md) on four profiles, 16 [Meraki Dashboard GET operations](docs/meraki.md), five [Cisco SD-WAN Manager GET operations](docs/manager.md), five [Cisco Catalyst Center GET operations](docs/catalyst-center.md) and 11 [Cisco APIC GET operations](docs/apic.md).

[Review history](docs/history.md) · [Refresh selected devices](docs/refresh.md) · [Assign account groups](docs/accounts.md) · [Follow discovery](docs/discovery.md) · [Recover interrupted work](docs/recovery.md) · [Inspect large tables](docs/large-tables.md)

## Collect over SSH

**Using Python sessions directly** — Upgrade for transport-level enforcement of [VRF inventory prerequisites](docs/routing-scopes.md#what-happens-on-the-wire). The application already reviewed prerequisites before issuing requests. Earlier direct session callers could send a preselected route request before reading the VRF list.

The Windows **Build inventory** editor creates a new local JSON inventory and imports JSON or CSV. Select **Live collection** for an exact target and command review before any connection. The [operator guide](docs/operator.md) covers session choices, credentials and verification.

Use only devices you administer with a read-only account. Keep the inventory, trusted host keys and results outside a public checkout. The following JSON is a **RelayMap inventory** with documentation addresses. Replace them with the intended devices. The platform and requested datasets select [fixed, sourced commands](docs/catalog.md). Omit `datasets` to use the profile defaults.

```json
{
  "devices": [
    {"name":"core", "host":"192.0.2.1", "platform":"cisco_nxos", "datasets":["version","lldp","interfaces"]},
    {"name":"access", "host":"192.0.2.2", "platform":"cisco_ios", "seed":false, "datasets":["version","lldp","ports"]}
  ]
}
```

Review the plan offline first. Provide an OpenSSH known-hosts file with keys verified through a trusted channel. Use a canonical IP or `[IP]:port` for non-default ports. Plain or hashed entries work. Markers and conflicting keys are rejected. An unknown or changed host key prevents login.

```powershell
uv run --locked relaymap plan ..\inventory.json
uv run --locked relaymap preflight ..\inventory.json --known-hosts ..\known_hosts
uv run --locked relaymap collect ..\inventory.json --username operator --known-hosts ..\known_hosts --out ..\runs\before
```

The `collect` command starts live collection. The default inventory uses one hidden password prompt. With [named accounts or SSH keys](docs/accounts.md), omit `--username` and provide each active group's login during review. The default is four parallel workers with one shell per device, a 20-second deadline per exchange, and a 4 MiB response limit including framing. Set `--workers`, `--timeout` and `--max-bytes` to change those limits.

By default every listed device is a seed. With `"seed": false`, the default trigger is an observed LLDP or CDP management address equal to the listed IP. A target may explicitly opt into [routing or address-table evidence](docs/discovery.md). A name match alone cannot initiate a connection. Discovery never expands beyond the supplied IP list. A device that was never observed remains a visible gap.

The SSH session expects a stable ASCII prompt or a [supported profile-specific prompt](docs/expanded.md#session-framing). Prompt detection uses a brief quiet interval and can be fooled by prompt-like output. Pagination, a prompt change, a timeout or a disconnect can end the session. RelayMap only changes terminal paging if explicitly selected on a supported profile. It never enters enable mode, tries alternate accounts or sends guessed continuation keys. Inspect the [command coverage and parser limits](docs/catalog.md) before interpreting any absence.

## Choose a collection profile

The table counts template selections. In addition there are [three IOS health choices](docs/ios-health.md) and [four Junos choices](docs/junos-chassis.md). The 252 fixed choices represent 251 distinct profile and command combinations because the Junos version request has two mutually exclusive readers. Archive-only readers cannot expand a live plan.

| Family | Platform value | Template catalog selections |
| --- | --- | ---: |
| Cisco IOS and IOS XE | `cisco_ios` | 35 |
| Cisco NX-OS | `cisco_nxos` | 29 |
| Arista EOS | `arista_eos` | 16 |
| Juniper Junos | `juniper_junos` | 14 |
| [Cisco IOS XR](docs/ios-xr.md) | `cisco_xr` | 24 |
| Cisco ASA | `cisco_asa` | 7 |
| Huawei VRP | `huawei_vrp` | 11 |
| FortiGate | `fortinet` | 6 |
| Palo Alto Networks PAN-OS | `paloalto_panos` | 6 |
| Aruba AOS-CX | `aruba_aoscx` | 8 |
| Cisco AireOS wireless controller | `cisco_wlc_ssh` | 11 |
| HPE Comware | `hp_comware` | 10 |
| HP ProCurve and ArubaOS-Switch | `hp_procurve` | 10 |
| ArubaOS | `aruba_os` | 3 |
| Check Point Gaia | `checkpoint_gaia` | 8 |
| ExtremeXOS | `extreme_exos` | 3 |
| Cisco S300 | `cisco_s300` | 9 |
| Nokia SR OS | `alcatel_sros` | 3 |
| Alcatel AOS | `alcatel_aos` | 8 |
| Brocade FastIron | `brocade_fastiron` | 5 |
| [Cisco Viptela vEdge](docs/vedge.md) | `cisco_viptela` | 4 |
| [MikroTik RouterOS](docs/routeros.md) | `mikrotik_routeros` | 15 |

Review the [base command references](docs/catalog.md), [extended commands and defaults](docs/profiles.md) and [session controls](docs/sessions.md). For supported version transcripts the `auto` profile selects among the first four families by default. [Explicit branches](docs/profile-branches.md) can include four more. Review the [Nexus 9000 release caveat](docs/sessions.md#optional-platform-identification) before selecting a version command.

**Automatic identification** rejects known mixed or duplicated version sections before follow-up commands. Use the [identification guide](docs/sessions.md#optional-platform-identification) to review the default scope and limitations. Older builds before 0.11 can accept some joined version responses.

## Work with a snapshot

| Task | CLI after `uv run --locked relaymap` |
| --- | --- |
| List supported platform and dataset names | `catalog` |
| Check XR routing and discovery evidence | `xr evidence RUN [--table encounters] [--expected DIGEST]` |
| Inspect route counts and withheld reads | `route-limits evidence RUN [--expected DIGEST]` |
| Inspect recorded SSH response timing | `ssh-reads RUN [--device NAME] [--expected SHA256]` |
| Check an issued site plan | `sites review PLAN_FOLDER [--expected SHA256]` |
| Match returned site folders | `sites build --plan PLAN_FOLDER --returns RETURNS --out NEW` |
| Group existing snapshots by operator label | `sites build --run SITE SNAPSHOT --run SITE2 SNAPSHOT2 --out NEW` |
| Review [RouterOS evidence](docs/routeros.md) | `routeros evidence RUN` |
| Match an IPv4 prefix in one recorded RouterOS context | `routeros route RUN DEVICE IP [--context-row ROW]` |
| Review possible additional starts offline | `seeds review INVENTORY PRIOR_RUN --days 7` |
| Recheck the historical basis for a collection | `seeds evidence RUN --basis PRIOR_RUN` |
| Compare an [IP Fabric export](docs/reference.md) | `reference compare RUN EXPORT --out NEW [--device-json FILE]` |
| Rebuild a comparison against the input files | `reference verify REPORT RUN EXPORT [--device-json FILE] [--expected SHA256]` |
| Inspect controller, AP, WLAN and switch observations | `wireless RUN [--table TABLE]` |
| Build a local [discovery history](docs/history.md) | `history build FOLDER --out NEW` |
| Verify the history and original data | `history verify HISTORY --source FOLDER` |
| Find observations by exact name, serial or IP | `history trace HISTORY QUERY` |
| Inspect [local trust and account assignments](docs/accounts.md) without a connection | `preflight INVENTORY --known-hosts FILE` |
| Review a [selective refresh](docs/refresh.md) without connecting | `plan INVENTORY --refresh-from BASE --select DEVICE` |
| Check device origins and the immediate parent | `freshness RUN --parent BASE` |
| Inspect accepted forwarding inputs | `forwarding coverage RUN --expected SHA256` |
| Compare one IPv4 destination offline | `forwarding lookup RUN DEVICE ADDRESS [--table fib\|cef_detail] --expected SHA256` |
| Review Junos member reports | `chassis evidence RUN --table pairs --expected SHA256` |
| Review Cisco APIC classes | `apic plan SCOPE_JSON` |
| Inspect APIC coverage or original object references | `apic evidence RUN --table coverage` or `apic evidence RUN --object NUMBER` |
| Recheck an APIC input file | `apic check-input RUN REQUEST_NUMBER FILE --expected SHA256` |
| Review a Catalyst Center selection | `catalyst plan SCOPE_JSON` |
| Inspect one Catalyst Center response | `catalyst evidence RUN --request NUMBER [--expected SHA256]` |
| Preview SD-WAN Manager GET operations | `manager plan SCOPE_JSON` |
| Preview scoped Dashboard GET operations | `meraki plan SCOPE_JSON` |
| Import Dashboard pages | `meraki import SCOPE_JSON RESPONSES --out NEW` |
| Inspect Dashboard receipt history | `meraki evidence RUN --table requests` |
| Classify a saved version response offline | `identify FILE [--candidate PROFILE] [--explain]` |
| Explain which OS family a saved version reply supports | `identify FILE --family-evidence` |
| Inspect version decisions and follow-ups | `identification RUN [--device NAME] [--expected DIGEST]` |
| Inspect recorded progress without connecting | `status RUN` |
| Review [discovery evidence](docs/discovery.md) | `discovery RUN` |
| Retrieve a range of verified rows | `inspect RUN DEVICE DATASET --offset 0 --limit 100` |
| Inspect [device attempts and delivery](docs/sessions.md) | `connections RUN` |
| Inspect reserved worker slots by device, account and site | `schedule RUN [--expected DIGEST]` |
| Inspect acquisition, parsing and local storage time | `timings RUN [--device NAME] [--dataset DATASET]` |
| Import one response file per device and dataset | `import INVENTORY FOLDER --out NEW` |
| Import [indexed Cisco migration toolkit archives](docs/toolkit.md) | `import INVENTORY FOLDER --toolkit --out NEW` |
| Check a run against a separately retained SHA-256 | `replay RUN --expected DIGEST` |
| Rebuild a missing report without contacting devices | `replay RUN --report NEW.html` |
| Salvage [completed responses from a stopped run](docs/recovery.md) | `recover UNSEALED --out NEW` |
| See changed rows and incomparable datasets | `compare BEFORE AFTER` |
| Build a local analysis report | `workspace RUN --before BASELINE --rules CHECKS_JSON --out NEW` |
| Separate timer drift and coverage changes | `changes BEFORE AFTER` |
| Normalized inventory and interface evidence | `inventory RUN` |
| Inspect reported port pairs | `path RUN SOURCE_DEVICE TARGET_DEVICE` |
| Follow IPv4 route candidates | `explain RUN SOURCE_DEVICE ADDRESS` |
| Inspect built-in evidence checks | `assurance RUN` |
| List the exact parser columns | `fields PLATFORM DATASET` |
| Check operator-defined conditions | `check RUN CHECKS_JSON` |
| Search parsed values | `find RUN TERM` |
| Correlate [ARP and MAC observations](docs/endpoint.md) | `locate RUN IP_OR_MAC` |
| Find all longest matching IPv4 routes in a captured table | `route RUN DEVICE IPV4 [--vrf NAME]` |

Use a new output directory for each run. A plain import reads `FOLDER/<device name>/<dataset>.txt` as the response body. Use stable local directories and regular files. The indexed toolkit adapter validates file sizes, hashes and recorded failure flags.

**Exit codes** — 0 means the requested operation succeeded without a reported gap, 1 indicates an input or verification error, 2 indicates incomplete coverage, an inconclusive lookup or an argparse usage error, 3 indicates an explicit check failure, and 130 indicates interruption. Read the JSON result and stderr together.

## Evidence and limits

The raw response files, parsed values and generated HTML can contain sensitive network details. Restrict access to the output folder. RelayMap does not encrypt files at rest. The report embeds parsed data and hashes. Raw device text stays out of the HTML. Choose a matching local file to verify its SHA-256 before viewing a bounded preview.

Device reports use a local plan, per-device journals, raw response bodies and SHA-256 digests. Dashboard and APIC runs retain selected native fields, request records and separate input and projection hashes. Replay checks the applicable version and parsing contract. Older snapshots verify only when their replay and stored report still match exactly. Controller responses may include additional devices and unprojected fields. Retain the reported snapshot digest separately when custody matters. Adjacent checksums alone cannot establish authenticity. Recovered journals lack a verified original seal.

Comparison preserves duplicate rows and flags changed identity bindings and missing evidence separately. For the same reviewed endpoint, `compare` and `changes` withhold table differences when both snapshots report nonempty but different chassis serial sets. A missing serial does not establish a replacement or confirm hardware continuity. Volatile values such as ages and uptimes can appear as changes. A longest-prefix result describes captured routing information. It cannot prove packet delivery. A neighbor report describes one direction of observation.

[Implementation and validation](docs/collection.md) · [Command sources](docs/catalog.md) · [Third-party notices](third_party/ntc-templates/NOTICE)

**Upgrading from 0.21** — [Rebuild discovery histories](docs/history.md#site-assignments) that include assigned site runs. Older histories could combine identical devices at distinct sites. Use the original returns, which retain their assignments.

## Examples by workflow

The examples below run locally. Each link opens a worked sequence and its expected results.

| Goal | Walkthroughs |
| --- | --- |
| Review TAR exports | [Compare saved requests and restore selected tables](docs/archives.md) · [Check the interactive example](tests/check_archive_browser.py) |
| Compare the catalog with published family pages | [Count row positions and exact texts](docs/family-coverage.md) |
| Review IPv4 interfaces | [Compare address and VRF observations](docs/ip-interfaces.md) · [Sample inputs](examples/ip-interfaces/README.md) |
| Inspect a planned request | [Trace commands, properties and parser fields](docs/command-sources.md) |
| Run several sources | [Plan, collect, verify and recover a mixed batch](docs/batch.md) · [Sample input](examples/batch/demo.batch.json) |
| Collect missing device tables | [Prepare and verify a smaller job](docs/gaps.md) · [Reproduce both simulations](tests/verify_gap_example.py) |
| Collect the affected sources again | [Select whole jobs](docs/repeat.md) · [Refresh individual devices](docs/refresh.md) |
| Compare route and forwarding evidence | [Inspect Cisco CEF, forwarding paths and module records](docs/forwarding.md) · [Sample inputs](examples/forwarding/README.md) |
| Inspect a Junos stack | [Trace each port pair](docs/junos-chassis.md#try-it-offline) · [Separate version sections](docs/junos-chassis.md#interpreting-the-evidence) |
| Check AP and switch records | [Compare controller, DHCP and switch evidence](docs/campus-access.md) |
| Follow a collection | [Inspect active positions, display progress on the CLI and save an offline activity report](docs/activity.md) |
| Limit route downloads | [Check routing table limits](#check-routing-table-limits) · [Review summary evidence](docs/route-limits.md) |
| Prepare a collection | [Review collection scope](#review-collection-scope) · [Inspect automatic profile decisions](#inspect-automatic-profile-decisions) · [Control collection load](#control-collection-load) |
| Verify a source | [Trace an ACI endpoint](#trace-an-aci-endpoint) · [Inspect a Catalyst Center link](#inspect-a-catalyst-center-link) · [Review a Manager export](#review-a-manager-export) · [Try the Dashboard collector](#try-the-dashboard-collector) |
| Understand a device session | [Check a slow SSH response](#check-a-slow-ssh-response) · [Check discovery decisions](#check-discovery-decisions) · [Review separate sites](#review-separate-sites) |
| Investigate IOS XR routing | [Compare XR routing instances](#compare-xr-routing-instances) · [Trace a named route](docs/routing-scopes.md) |
| Review endpoint and path evidence | [Collect only the VLANs you select](#collect-only-the-vlans-you-select) · [Trace two VLANs across the same switches](#trace-two-vlans-across-the-same-switches) · [Try the routing demo](#try-the-routing-demo) |
| Compare wireless and WAN records | [Explore a Dashboard network](#explore-a-dashboard-network) · [Explore wireless and wired evidence](#explore-wireless-and-wired-evidence) · [Explore SD-WAN evidence](#explore-sd-wan-evidence) |
| Review previous runs | [Start with the change lab](#start-with-the-change-lab) · [Explore five collection runs](#explore-five-collection-runs) · [Try a selective refresh](#try-a-selective-refresh) |
| Examine other inputs | [Explore RouterOS](#explore-routeros) · [Compare with IP Fabric](#compare-with-ip-fabric) |

### Check routing table limits

In the launcher choose **Route limits demo**. Open **Route limits** in the report. Two tables meet their limits. Four requests are withheld. Inspect the summary for RED and compare the BGP count with the configured ceiling.

```powershell
$limits = uv run --locked relaymap route-limits demo --out runs/limits | ConvertFrom-Json
uv run --locked relaymap route-limits evidence runs/limits --expected $limits.sha256
```

These local examples return 2 because of deliberate coverage gaps. Use **Build inventory → Route limits** for your own selections. Read the [unit and scope restrictions](docs/route-limits.md) before live use.

### Compare XR routing instances

From **Routing demo**, enable **Explore IOS XR routing and scoped discovery**. Open **IOS XR → Discovery** for the three reasons `held-01` remained uncontacted. In **Routes**, compare `203.0.113.77` from `metro-01`.

```powershell
$xr = uv run --locked relaymap xr demo --out runs/xr | ConvertFrom-Json
uv run --locked relaymap xr evidence runs/xr --table encounters --expected $xr.sha256
uv run --locked relaymap route runs/xr metro-01 203.0.113.77 --vrf red
uv run --locked relaymap route runs/xr metro-01 203.0.113.77 --vrf blue
```

Expect 15 accepted selections of 17 and two gaps. The [XR guide](docs/ios-xr.md) covers source references, role changes, limitations and live review.

### Trace an ACI endpoint

Use **Cisco APIC → Cisco DevNet example** or run the following offline.

```powershell
$aci = uv run --locked relaymap apic demo --out runs/aci | ConvertFrom-Json
uv run --locked relaymap apic evidence runs/aci --table endpoints --expected $aci.sha256
Invoke-Item -LiteralPath .\runs\aci\report.html
```

Select the first endpoint to review its ten supporting objects. Two reported paths match a configured binding and explicit pair. The other three paths are unknown, so both CLI commands return 2. [The APIC guide](docs/apic.md) covers original file checks, archived class replies and the separate limits of a live selection.

### Inspect a Catalyst Center link

Choose **Catalyst Center → Run example** in the launcher or use these offline commands.

```powershell
$center = uv run --locked relaymap catalyst demo --out runs/center | ConvertFrom-Json
uv run --locked relaymap catalyst evidence runs/center --request 8 --expected $center.sha256
Invoke-Item -LiteralPath .\runs\center\report.html
```

In **Catalyst Center → Topology**, select `library-02`. Two reported links in this example have corroborating evidence. A third names a port that belongs to a different owner. Exit code 2 calls attention to four deliberate review items. Read the [operator guide](docs/catalyst-center.md) before preparing a live plan.

### Check a slow SSH response

In **Live collection**, open **SSH timing**. The default quiet interval after a possible command prompt is now 500 ms. This gives more time for delayed output and increases per-command latency. Read the [limits and caveats](docs/ssh-responses.md). For a test using only this machine, run the following from a checkout.

```powershell
uv run --locked python -m tests.ssh_samples runs/ssh
uv run --locked relaymap ssh-reads runs/ssh/idle
Invoke-Item -LiteralPath .\runs\ssh\idle\report.html
```

Both loopback cases deliberately stop after two complete responses. The review returns 2. Open **SSH responses**, select **Version** and compare the buffered bytes with the captured body.


### Review separate sites

Open **Compare snapshots**, select **Site collection example**, and run it offline. The example has two returned sites, one missing site and two different devices at `192.0.2.1`. Choose **Overlaps**, open the address, and compare the independent reports.

```powershell
uv run --locked relaymap sites demo --out runs/sites
uv run --locked relaymap sites verify runs/sites
Invoke-Item -LiteralPath .\runs\sites\report.html
```

The first command returns 2 for the deliberate gaps. The second returns 0 after reconstructing the example from its original inputs. See the [site workflow](docs/sites.md) for real inventories and existing controller snapshots.


### Explore RouterOS

In **Routing demo**, check **Explore MikroTik RouterOS neighbors and routing marks**. Run the example and choose **Review RouterOS**. Follow the two candidate bridge ports to their response rows. In **Route lookup**, compare BLUE and RED for `203.0.113.140`.

```powershell
uv run --locked relaymap routeros demo --out runs/quay
uv run --locked relaymap routeros route runs/quay quay-01 203.0.113.140 --context-row 4
Invoke-Item -LiteralPath .\runs\quay\report.html
```

The [simulation](examples/routeros/README.md) returns 2 because one listed device lacks an approved discovery trigger. The scoped query returns one recorded blackhole route. The [guide](docs/routeros.md) describes the supported output formats and interface correction.


### Check discovery decisions

In **Discovery history**, choose **Run historical seeds example**. The core's neighbor report is missing in the second run. One approved device returns a matching serial, one has a different serial, and three are never scheduled. Open a row in **Discovery rounds** to inspect the decision.

```powershell
uv run --locked relaymap seeds demo --out runs/starts
uv run --locked relaymap seeds evidence runs/starts/after --basis runs/starts/before
Invoke-Item -LiteralPath .\runs\starts\after\report.html
```

Both commands return 2 in this simulation. The [guide](docs/history-seeds.md) explains which profiles qualify and how to select an earlier run without changing the inventory.


### Compare with IP Fabric

Open **Compare snapshots**, choose **IP Fabric comparison example**, and select **Run example**. The simulation includes three paired devices, an address-only observation and a serial conflict. In **ARP entries**, select the row with a different MAC and inspect the local response.

```powershell
uv run --locked relaymap reference demo --out runs/reference
uv run --locked relaymap reference verify runs/reference
Invoke-Item -LiteralPath .\runs\reference\report.html
```

The demo returns 2 for review. A successful verification returns 0. The [comparison guide](docs/reference.md) explains the supported local files, their sources and the distinction between agreement and completeness.


### Review a Manager export

In **SD-WAN Manager**, run the simulated export. Choose **Manager tables**, select a count from central to ridge and inspect a source row. The matrix compares opposite BFD observations. It does not establish a physical connection.

```powershell
uv run --locked relaymap manager demo --out runs/manager
uv run --locked relaymap manager evidence runs/manager --table review
Invoke-Item -LiteralPath .\runs\manager\report.html
```

The [example](examples/manager/README.md) contains two empty groups and returns 2 to preserve that uncertainty. The [guide](docs/manager.md) explains the five GET paths, inventory scope, digest checks and historical data limits.


### Explore SD-WAN evidence

Under **Routing demo**, enable **Explore vEdge control connections and VPNs** and run the example. Open **SD-WAN**. Follow the two transport records for one OMP peer, inspect the site conflict, then compare the two VPNs that report `198.51.100.55`.

```powershell
uv run --locked relaymap vedge-demo --out runs/vedge
uv run --locked relaymap vedge runs/vedge --device branch-01 --vpn 10 --table arp
Invoke-Item -LiteralPath .\runs\vedge\report.html
```

The [example](examples/vedge/README.md) contains one deliberately unobserved device. The overall demo returns 2. The filtered VPN 10 query returns 0.


### Review collection scope

Choose **Collection scope** in the Windows launcher and run the six-device example offline. Two devices are excluded and three have fewer tasks. Inspect the 20 removed selections and compare them with 31 retained datasets. To filter your own list, clear the example checkbox, choose the original inventory and select **Edit filters**.

```powershell
uv run --locked relaymap scope demo --out runs/scope
uv run --locked relaymap scope evidence runs/scope
Invoke-Item -LiteralPath .\runs\scope\report.html
```

Scope files and snapshots include the original inventory. Keep them private. The [guide](docs/collection-scope.md) explains how to verify a saved plan and use the [example filters](examples/lab/filters.json).


### Collect only the VLANs you select

In **Campus demo**, choose **Review individual VLAN queries on IOS and NX-OS**, then **Run query demo**. Open **VLAN queries** and click the IOS entry for VLAN 1002. Follow its source row to the original status. The [two-switch example](examples/switching/per-vlan/README.md) deliberately withholds two requests, so the full demo returns 2. The two VLAN 10 queries both succeed.

```powershell
uv run --locked relaymap switching-demo --per-vlan --out runs/per-vlan
uv run --locked relaymap vlan-queries runs/per-vlan --vlan 10
Invoke-Item -LiteralPath .\runs\per-vlan\report.html
```


### Trace two VLANs across the same switches

In **Campus demo**, choose **Compare VLAN paths and spanning-tree evidence**. Run the demo and open **VLAN paths**. Follow VLAN 10 through `relay-01`. Switch to VLAN 20 and inspect the direct link. Select `closet-01` as the destination to see which evidence is missing.

```powershell
uv run --locked relaymap switching-demo --out runs/switching
uv run --locked relaymap switching runs/switching --vlan 10 --source core-01 --target access-01
Invoke-Item -LiteralPath .\runs\switching\report.html
```

The [five-switch simulation](examples/switching/README.md) has a deliberate native VLAN mismatch. Chain results describe recorded conditions only. No packet is sent.


### Inspect automatic profile decisions

In **Campus demo**, enable **Review automatic profile selection**. Run the example and open **Identification**. Compare `core-01` with `mixed-01`. One follows the reviewed NX-OS plan and the other receives no follow-up.

```powershell
uv run --locked relaymap identification-demo --out runs/profiles
uv run --locked relaymap identification runs/profiles --device mixed-01
Invoke-Item -LiteralPath .\runs\profiles\report.html
```

Both commands return 2 for the deliberate conflict. The [simulation](examples/identification/README.md) uses eight permitted branches and nine inventory entries. To review the exact commands without collecting, run `uv run --locked relaymap plan examples/identification/inventory.json`.


### Explore a Dashboard network

Choose **Meraki demo** and check **Explore routing, wireless and stack evidence**. In the report, open **Network evidence** and follow the switch stack's route to the corresponding interface and stack inventory. The [Harbor simulation](examples/dashboard/README.md) includes 28 responses, one disabled route and three wireless status records.

```powershell
uv run --locked relaymap meraki demo --network --out runs/harbor
uv run --locked relaymap meraki evidence runs/harbor --table static_routes
Invoke-Item -LiteralPath .\runs\harbor\report.html
```


### Control collection load

In **Change lab**, enable **Limit simultaneous work by site and account** and **Refresh only the core and border in the second run**. Start the lab. Open **Session limits** and switch to the first snapshot to see how six devices shared three available account slots. Choose **Connections** and **Command timings** to inspect individual responses.

```powershell
uv run --locked relaymap lab --site-limits --refresh --out runs/limited
uv run --locked relaymap schedule runs/limited/before
uv run --locked relaymap timings runs/limited/after --device core-01
Invoke-Item -LiteralPath .\runs\limited\report.html
```

The first command returns code 3 for an intentional rule failure. The [example](examples/lab/session-limits.json) uses only local files. Each bar covers a reservation through the device journal write. Overlap cannot establish simultaneous logins. The [guide](docs/session-limits.md) covers planning, live use, recovery and timing limits.


### Explore wireless and wired evidence

In **Campus demo**, check **Explore wireless controllers and access points**, then click **Run wireless demo**. Open **Explore wireless** in the report and select `theatre-03`. Its Ethernet address appears in two switch tables. Inspect both records before making any claim about the physical connection.

```powershell
uv run --locked relaymap wireless-demo --out runs/wireless
uv run --locked relaymap wireless runs/wireless --table review
Invoke-Item -LiteralPath .\runs\wireless\report.html
```

The [simulated campus](examples/wireless/README.md) covers 24 responses, 55 parsed records and four wireless review items. A successful collection can still reveal inconsistent evidence.


### Explore five collection runs

Open **Discovery history** in the launcher and select the built-in example. In the report, follow one device from the complete baseline through a selective refresh, partial results and a missing seed report. A device that was never contacted remains distinct from a failed connection.

```powershell
uv run --locked relaymap history demo --out runs/history
uv run --locked relaymap history trace runs/history floor-01
Invoke-Item -LiteralPath .\runs\history\report.html
```


### Try a selective refresh

Choose **Change lab** and enable **Refresh only the core and border**. Open **Evidence age** to see two new transactions and four retained ones. **Changes** separates 19 newly processed datasets from 32 older tables. The original six-device snapshot remains available.

```powershell
uv run --locked relaymap lab --refresh --out runs/refresh
uv run --locked relaymap freshness runs/refresh/after --parent runs/refresh/before
Invoke-Item -LiteralPath .\runs\refresh\report.html
```

The intentional check failure returns code 3 from the first command. The second verifies the retained records against their parent. See the [selection and recovery rules](docs/refresh.md) before live use.

### Try the routing demo

In **RelayMap.exe**, choose **Routing demo**. Open **Routing tables**, click BLUE on `edge`, enter `198.51.100.55` and choose **Trace routes**. Switch to RED and see the next hop change. AMBER was requested but never observed, so its route request was skipped. These are simulated observations.

```powershell
uv run --locked relaymap routing-demo --out runs/routing
uv run --locked relaymap explain runs/routing edge 198.51.100.55 --vrf BLUE
Invoke-Item -LiteralPath .\runs\routing\report.html
```

The [offline demo](examples/routing/README.md) returns **exit code 2** for the missing AMBER observation. Review [selection, command sources and limitations](docs/routing-scopes.md) before using scoped collection.

To see planned accounts without providing any credentials, select **Include example account groups** in the launcher, or run `uv run --locked relaymap routing-demo --accounts --out runs/groups`. The [account exercise](examples/accounts/README.md) retains separate counts for assigned devices, connection attempts and accepted logins.


### Try the Dashboard collector

Open **Meraki demo** in the Windows launcher, or run the same two-network simulation from this checkout. No controller credentials are used.

```powershell
uv run --locked relaymap meraki demo --out runs/dashboard
uv run --locked relaymap meraki evidence runs/dashboard --table issues
Invoke-Item -LiteralPath .\runs\dashboard\report.html
```

Both collector commands return **exit code 2**. The [simulated responses](examples/controller/README.md) include two missing device datasets and three review items. Use **API requests** to verify an individual response, **Switch ports** to compare configuration and reported state, and **Controller review** to see why some observations cannot be joined. The [Dashboard guide](docs/meraki.md) covers live scope selection, supported operations, file import, limits and offline recovery.

### Start with the change lab

See the [evidence architecture and actual code path](docs/evidence-architecture.md) for how a saved input becomes a sealed review.

For a local, step-by-step evidence review, run `relaymap evidence-lab --out runs/evidence-lab` and open **index.html**. It replays the synthetic Before, After and Selective snapshots, and lets you inspect the exact witness behind each result. See the [offline evidence lab](docs/evidence-lab.md). For your own saved snapshots, use [evidence review](docs/evidence-review.md) to ask bounded questions and reopen the exact report later. Use [saved IPv4 ACL evidence](docs/ipv4-acl-evidence.md) to model one reviewed packet against one pinned saved ACL. It does not establish device enforcement. For IPv6, see the separate [saved RIB](docs/ipv6-rib.md) and [neighbor-cache](docs/ipv6-neighbor-evidence.md) readers. The [five-minute acceptance card](docs/operator-acceptance.md) separates the saved example workflow from native Windows checks.

To trace one saved response to the independent installed catalog and an optional native row, start with the [saved command receipt workshop](docs/saved-command-receipt.md). The [saved discovery call chain](docs/saved-discovery-call-chain.md) explains an exact profile decision and a gated named-routing example. Both operate on local saved inputs.

Move one exact review and its saved run(s) with the [offline project transfer](docs/project-transfer.md). Inspect separate forward/return, FIB, LLDP, port and optional ACL observations in the [saved IPv4 diagnostic](docs/reachability-diagnostic.md).

For a selected pair, [open the pinned topology evidence](docs/saved-topology-evidence.md)
and follow both saved LLDP or IOS CDP detail receipts. Inspect the [three
separate Catalyst trunk fields](docs/ios-trunk-evidence.md) for one explicit
VLAN. Build a [saved migration worksheet](docs/saved-migration-worksheet.md)
from explicitly planned source and target labels, with a values-only CSV
or private HTML output. None of these views establishes physical wiring,
live traffic or permission to perform a change.

Open `RelayMap.exe` and choose **Change lab**. The launcher verifies two offline snapshots of six simulated devices and opens a local workspace in your browser. Compare the BGP state, locate a changed MAC entry, and trace why a captured route is no longer available. The follow-up deliberately omits two captures. Both are shown as missing evidence.

With Python 3.12 or later and [uv](https://docs.astral.sh/uv/), run the same exercise from this checkout. Initial dependency installation needs internet access.

```powershell
uv sync --locked
uv run --locked relaymap lab --out runs/change-lab
Invoke-Item -LiteralPath .\runs\change-lab\report.html
```

A deliberate failed rule makes this lab return **exit code 3**. The [expected results](examples/lab/README.md) explain each difference.


[Operator guide](docs/operator.md) · [Analysis and limitations](docs/analysis.md) · [Build for Windows](windows/README.md)
