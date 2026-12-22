# Run RelayMap on Windows

Choose **IP Fabric archives → Offline archive example → Run example** to try the [archive review](../docs/archives.md). Choose **Review one export** or **Compare two exports** for your own local files. The reader will neither open an appliance session nor run a stored command.

Choose **IOS health demo → Run example** to inspect [memory pools, device time and NTP associations](../docs/ios-health.md) from synthetic files. Open the example device in Inventory and choose a dataset. The demo reads no credentials and makes no device connection.

Choose **IP interface demo** to [inspect source rows and routing context](../docs/ip-interfaces.md). Open **Command sources** and select **Family coverage** for the [published CLI comparison](../docs/family-coverage.md). Both examples are offline.

Choose **Missing tables → Three-request example** to review a partial collection and the two different outcomes of a reduced job. Open [the guide](../docs/gaps.md) before using **Prepare a follow-up job** or **Load a verified job**. Neither action initiates collection.

Choose **Mixed collection → Selected-source example** to repeat two of three jobs with [updated inputs](../docs/repeat.md). Open **Check against previous batch** to recheck both reports. **Open command sources** in a plan review ends the review and opens an offline reference without collecting.

Choose **Mixed collection → Four-source example** for a local run across the device collector and three controller adapters. [The batch guide](../docs/batch.md) covers plan review, verification, credentials and recovery.

Choose **Cisco access demo** and open **Cisco access** to see a reported port conflict. Select **Review 7 source rows** to trace the evidence. See the [access guide](../docs/campus-access.md) for model and syntax limits.

After a local example, select **Last activity**. Choose **Review events** to find withheld steps. **Save HTML** exports the displayed state separately. The [activity guide](../docs/activity.md) also covers CLI progress and limits.

Choose **Command sources** to review CLI references and controller operations offline. Load an optional plan and inspect the **My plan** tab or leave the file blank to browse every supported choice. See [the source guide](../docs/command-sources.md).

Choose **Route limits demo** to review a [three-router simulation](../examples/route-limits/README.md) without network access. For real inventories choose **Build inventory → Route limits**. Only eligible tables receive full requests. The [guide](../docs/route-limits.md) lists supported profiles and units. In 0.25 the inventory editor also separates the Route VRFs field and the Add device button.

In **Live collection**, select **SSH timing** for the response deadline, optional silence limit and prompt wait. Choose **SSH responses** in a new SSH snapshot to inspect stalls and additional data after a possible prompt. See the [timing guide](../docs/ssh-responses.md).

Choose **Compare snapshots → Site collection example** to inspect coverage and a reused management IP. **Prepare site jobs** creates independent collection files. **Review site returns** checks them against the manifest. **Combine named snapshots** groups prior reports without creating an assignment. See the [sites guide](../docs/sites.md).

In **Routing demo**, select **Explore MikroTik RouterOS neighbors and routing marks**. Use **Review RouterOS** to examine bridge candidates and look up a destination in two different recorded contexts. See the [RouterOS guide](../docs/routeros.md).

Under **Discovery history**, select **Run historical seeds example**. The second run has no LLDP response from the core. In **Discovery rounds**, compare the changed serial with the successful additional start. See the [history seeds guide](../docs/history-seeds.md) for date controls, supported profiles and review.

Under **Compare snapshots**, choose **IP Fabric comparison example** or **IP Fabric export**. The [comparison guide](../docs/reference.md) explains how to check a serial conflict, verify an original file and inspect ARP observations. The device file chooser supports multiple selections. Use **Clear files** before choosing a different set.

Under **Routing demo**, choose **Explore IOS XR routing and scoped discovery**. In [the XR example](../examples/xr/README.md) inspect the deferred device, route backups and separate routing tables. The [XR guide](../docs/ios-xr.md) covers the fifteen optional requests.

Choose **Forwarding demo** for an [offline Cisco comparison](../docs/forwarding.md). Select an address under the query controls or enter a numeric IPv4 destination. Choose **Save lookup JSON** to retain that one result. **Export coverage CSV** saves the displayed selection list.

Choose **Junos chassis demo** to open [the Junos example](../docs/junos-chassis.md). Inspect a line or select the amber port conflict. Use the device selector to review two numbered software versions on the second input.

Choose **Cisco APIC** to open the [pinned local export](../examples/apic/README.md), import a file or review one class selection. Open **ACI fabric → Coverage** to tell an empty reply from an unrequested class. The [APIC guide](../docs/apic.md) describes the per-class files and the limits of live reads.

Choose **Catalyst Center** for the [ten-response example](../examples/catalyst/README.md), saved JSON pages or HTTPS collection. **Build Catalyst plan** sets the controller, page size, device and interface limits and topology selection. Check the [source and permissions guide](../docs/catalyst-center.md) before live use. The left-hand navigation scrolls when windows are short.

Choose **SD-WAN Manager** for a [simulated export](../examples/manager/README.md), a single-file import, saved Manager responses or verified HTTPS collection. Use **Build Manager plan** for the Manager IP, port, specific system IDs and follow-ups. Review the [Manager guide](../docs/manager.md) before live use.

For direct Viptela text collection, open **Routing demo** and check **Explore vEdge control connections and VPNs**. Choose **Run vEdge demo** and follow the [guide](../docs/vedge.md) to inspect the records offline.

Unpack the whole folder. Keep `RelayMap.exe`, `RelayMap-CLI.exe` and `_internal` together.

Choose **Collection scope** to run the [filter example](../docs/collection-scope.md) offline. To prepare a new filtered inventory, clear **Use six simulated devices and example filters**, browse to your original inventory, and select **Edit filters**. Review the remaining requests and save a separate JSON file. The original list is included in that file and the resulting snapshot. Keep both private.

- **RelayMap.exe** starts the operator window in offline demo mode. Pick a local output directory and click **Run demo**. The app creates a new subfolder, verifies the results, and opens the local HTML in your default browser. The simulated campus deliberately has one missing file.
- **Explore wireless controllers and access points** under **Campus demo** loads [one simulated AireOS controller and two switches](../examples/wireless/README.md). In the report choose **Explore wireless**. Click an AP to see its image and matching wired records.
- **Review automatic profile selection** under **Campus demo** loads [nine simulated targets](../examples/identification/README.md). Open **Identification** to compare strong and conflicting version evidence. Under **Build inventory**, choose `auto` and **Profiles** to prepare your own [reviewed follow-ups](../docs/profile-branches.md).
- **Compare VLAN paths and spanning-tree evidence** under **Campus demo** runs [five simulated switches](../examples/switching/README.md). Open **VLAN paths**, compare VLANs 10 and 20, then select a port pair to inspect both sides. The [operator guide](../docs/switching.md) explains blocked, conflicting and missing evidence.
- **Review individual VLAN queries on IOS and NX-OS** under **Campus demo** loads [two switches with parallel links](../examples/switching/per-vlan/README.md). Open **VLAN queries**. Two requests are intentionally withheld. To prepare your own [individual selections](../docs/vlan-queries.md), enter **STP VLAN IDs** in **Build inventory**.
- **Change lab** replays two six-device snapshots, opens the paired report and includes an intentional rule failure. No live device is involved.
- **Limit simultaneous work by site and account** in **Change lab** runs the example [session limits](../docs/session-limits.md). In a device import or **Live collection**, **Session limits** opens the editor for your current inventory. After collection, inspect the timeline and **Connections → Command timings**.
- **Discovery history** groups [verified local snapshots](../docs/history.md) in one offline timeline. The checked example option creates five simulated runs. With the example option cleared, select a folder of related device snapshots and a private output location.
- **Refresh only the core and border** limits the change lab's second pass to two devices. Open **Evidence age** to inspect the original transaction times. For your own captures choose **Selective refresh** in a device import or collection view. See the [refresh guide](../docs/refresh.md).
- **Routing demo** collects four devices from [simulated routing tables](../examples/routing/README.md). In **Routing tables**, click BLUE for `edge` and trace `198.51.100.55`. Switch to RED to compare the other routing instance.
- **Include example account groups** adds three fictional [account assignments](../examples/accounts/README.md) to the offline routing example. Use **Accounts** to review planned methods and device counts. Read [the preflight and account guide](../docs/accounts.md) before using your own keys.
- **Meraki demo** imports [two simulated networks](../examples/controller/README.md) with overlapping addresses, a missing port status and conflicting neighbor information. **Dashboard files** imports your existing response pages. **Build scope** saves a new local selection. **Live Dashboard** requires [scope review and a hidden access token](../docs/meraki.md).
- **Build inventory** creates a reviewed list of devices, transports and datasets. The **Compare snapshots** view accepts an optional baseline and a rules file.
- **Explore routing, wireless and stack evidence** in **Meraki demo** loads the [Harbor simulation](../examples/dashboard/README.md). Check **Network evidence** and follow the request numbers. The [network guide](../docs/dashboard-network.md) explains eligibility, both file layouts for switches and stacks, and the separate network operations.
- **Open snapshot** verifies an existing run before opening its report. Keep the plan, journals, raw files, snapshot, checksum and report together.
- **Live collection** requires a [reviewed inventory](../README.md#collect-over-ssh) and a local output directory. SSH requires trusted host keys. [Vendor APIs](../docs/vendor-api.md) verify TLS certificates. Review the devices and literal commands. Credentials are requested for that run only. Clicking **Connect and collect** starts connections.
- **RelayMap-CLI.exe** accepts the same arguments as `relaymap` in the [CLI guide](../README.md). It also supports `--check-desktop`, which checks the packaged libraries, templates, hidden Tk window, simulated campus, IOS health evidence, change lab, routing demo, Dashboard, SD-WAN Manager and Catalyst Center. Exit code 0 indicates that check passed.

## Build a portable folder

The build used 64-bit CPython 3.14.8 with Tcl/Tk, uv and PyInstaller 6.22.3. From the repository root in PowerShell, use a new build environment and empty output paths.

```powershell
$env:UV_PROJECT_ENVIRONMENT = Join-Path (Get-Location) 'build/windows-env'
uv sync --locked --python 3.14 --no-dev
$python = Join-Path $env:UV_PROJECT_ENVIRONMENT 'Scripts/python.exe'
uv pip install --python $python pyinstaller==6.22.3
& $python -m unittest discover -s tests -t . -v
& $python -m PyInstaller --distpath dist --workpath build/pyinstaller windows/RelayMap.spec
.\dist\RelayMap\RelayMap-CLI.exe --check-desktop
```

The spec takes public examples from `examples/demo`, `examples/lab`, `examples/controller`, `examples/dashboard`, `examples/routing`, `examples/accounts`, `examples/wireless`, `examples/identification`, `examples/switching`, `examples/vedge`, `examples/manager`, `examples/routeros`, `examples/catalyst`, `examples/xr`, `examples/route-limits`, `examples/campus-access`, `examples/batch`, `examples/apic`, `examples/junos-chassis`, `examples/forwarding`, `examples/ip-interfaces` and `examples/ios-health`. Keep these folders free of private files. The unsigned executables share a runtime and 253 distinct template files, including three archive-only bindings. This build does not imply code signing, hardware qualification or validation on another Windows host.

## Offline recipient acceptance

A successful build or packaged smoke check is not a release qualification. Record each gate against the exact delivered bundle; keep the release on hold if any required gate is unverified.

| Gate | Required evidence |
| --- | --- |
| Delivery integrity | Pin the source commit, archive name, byte count and SHA-256. Verify the extracted file manifest, including both executables and their shared runtime. A missing or renamed expected payload must fail publication; do not count a successful build job alone. |
| Packaged smoke | Run the bundled `--check-desktop` and record its exit code. This check creates and hides a Tk window; it does not establish visible operator launch or local report opening. |
| Standalone recipient | On clean, offline, standard-user Windows without usable host Python or Tk, launch the extracted GUI and CLI independently. Confirm the visible window, CLI result and bundle-owned runtime dependencies. A wheel kit tested with an installed Python interpreter is not equivalent. |
| Synthetic operator workflow | Run the offline simulated campus with its intentional missing response. Confirm the local report actually opens and incomplete evidence remains visible. Missing evidence must not become a confirmed empty table or a fresh successful observation. |
| Relocation and replay | Close the session, move the entire saved synthetic project to a new absolute path, relaunch and reopen. Check the evidence, receipt and review status against the original. Preserve original files. |
| Recovery | Separately check an interrupted save and recovery. A normal reopen alone does not establish interrupted-save recovery. |
| Resource limits | Record first visible GUI launch, CLI launch, project open/save/reopen times and combined peak memory under the agreed test conditions. Retain slow or failed trials and identify untested gates. |

An offline synthetic pass does not establish physical-device compatibility, production scale, code signing or acceptance on other Windows configurations. The receipt must distinguish observed results from untested gates.

The source launcher can also run with `uv run --locked python -m relaymap.desktop` if the selected interpreter has Tk. The CLI works without Tk.
