# Start a collection

Already have an IP Fabric TAR export? Use **IP Fabric archives** for the [offline reader](archives.md). It compares evidence without contacting the listed devices. A separate inventory governs any new job.

To compare Cisco interface addresses with routing-instance membership, see the [IPv4 interface guide](ip-interfaces.md). Use **Family coverage** in **Command sources** to review [the exact published row matches](family-coverage.md) for your platform.

For an earlier direct collection with missing results, start with [Missing tables](gaps.md). Choose the original inventory and a verified device snapshot. Generating the assignment and loading it into the collector are offline steps.

For multiple sources choose **Mixed collection**. The [four-source example and batch builder](batch.md) demonstrate separate approvals, parallel work, partial returns and recovery. Choose [Repeat selected sources](repeat.md) to run whole jobs again without opening unrelated inputs or reusing old returns.

For controller APs, DHCP snooping or disabled-port reports, see [Cisco access evidence](campus-access.md). Verify the selected device family before using these optional tables.

Open **Activity** during collection or **Last activity** afterward. Review pending commands and saved controller receipts before investigating individual gaps. See [activity and offline export](activity.md).

To inspect the planned commands and field sources offline, open **Command sources** and choose a plan. You can reuse a file selected in the previous collection pane. See the [source browser guide](command-sources.md).

For direct SSH, use **SSH timing** in **Live collection**. Review the total response limit, optional maximum silence and wait after a possible prompt. [Response timing](ssh-responses.md) explains the 500 ms default and the available exchange evidence.

For independent collectors, choose **Compare snapshots → Prepare site jobs**. Issue a separate inventory for each location. A `.site.json` file can be used in the corresponding direct collection mode. See [site job delivery and verification](sites.md).

For [MikroTik RouterOS](routeros.md), use an explicit profile and plain root prompt. Choose `routeros_neighbor` under **Evidence sources** only for listed devices that may be reached from a generic neighbor report.

To start a listed device from [prior evidence](history-seeds.md), choose **History seeds** under **Response files** or **Live collection**. Choose the same source method, set an age limit and explicitly mark each extra target. A later live review still requires the usual trust and credential checks.

To check a collection against IP Fabric, open **Compare snapshots** and select **IP Fabric export**. Choose one verified local run, an inventory CSV or JSON and optional individual device JSON files. The [comparison guide](reference.md) lists the exact source fields. No connections are made.

For [Cisco forwarding evidence](forwarding.md), select `fib` on IOS or NX-OS, `cef_detail` on IOS, or `forwarding_adjacency` on NX-OS. Select `routes` separately for the routing comparison. Check authorization and expected size before collecting full displays.

For [Junos chassis](junos-chassis.md) evidence, choose the explicit Junos profile in **Build inventory**. Select membership and port records for reciprocal checks, plus topology when available. Choose the numbered version reader only if you do not require the standard version reader or automatic platform confirmation.

Use **Cisco APIC → Cisco DevNet example** for a [local ACI export](apic.md). **Build APIC plan** saves a reviewed list of object classes. Use **Saved class responses** for archived replies. For live use, review the entire controller selection before entering an existing APIC session cookie value. The example address cannot be used for a live connection.

For [Cisco Catalyst Center](catalyst-center.md), use **Build Catalyst plan** to set the controller IP and request limits. Start with **Simulated controller**. **Saved JSON responses** works without a token. In **Live HTTPS**, check the whole inventory scope, port, trust and page limits before supplying an existing token.

For controller-based SD-WAN data, use [SD-WAN Manager](manager.md). **Import DevNet export** reads one local file. **Saved Manager responses** takes an explicit plan and a local folder. **Live HTTPS** presents the origin and all possible GET requests before asking for an existing bearer token. Keep the initial inventory response private. It may contain devices beyond the follow-up list.

The [Viptela collector](vedge.md) has an explicit text profile and an offline example. For a listed non-seed, **vEdge ARP VPNs** enables ARP evidence only for the selected VPN IDs. Other checked evidence sources remain alternatives.

To reduce an existing direct-device inventory, choose **Collection scope** and follow the [filter guide](collection-scope.md). The scope editor works offline and preserves your source inventory. Choose the saved JSON as the input to file import or live collection. Review the exclusions and selected command text before providing credentials.

For an offline timeline, choose **Discovery history**. Start with the simulated runs or select a local folder of related snapshots. Select **Use snapshots** to reopen one verified run or compare two original captures. See [discovery history](history.md).

For organization-level collection use the [Cisco Meraki Dashboard guide](meraki.md). The **Build scope** editor, offline **Meraki demo** and **Dashboard files** workflows run without network access. **Live Dashboard** uses a reviewed selection and a hidden bearer credential. The instructions below apply to direct device sessions.

For an offline introduction, open **Change lab** in the desktop launcher. It runs the [six-device comparison](../examples/lab/README.md) from two sets of simulated responses. Use the snapshot picker to switch between Before and After. Check **Changes**, **Intent checks**, **Path lookup** and **Endpoint lookup**.

## Create an inventory

For a target with several approved possibilities, choose `auto` and open **Profiles**. Select the permitted families and follow-up datasets. The [conditional plan guide](profile-branches.md) explains the required version evidence and the difference between permitted and actual work. Leave the four-profile selection unchanged for existing shared plans.

Choose a non-secret **Account label** and a **Login method** for each device. The optional local JSON and CSV fields are `account` and `auth_method`. Keep the defaults for one shared password prompt. [Account selection and local trust checks](accounts.md) explain separate groups, SSH keys, retained transactions and hidden prompts.

For optional [route limits](route-limits.md), select route datasets or VRF names and choose **Route limits**. Set a maximum total or BGP count per table. The plan shows each additional summary request before its table. A mismatched or missing counter cannot establish eligibility. The units differ by profile.

For [named IPv4 routing tables](routing-scopes.md), select Cisco IOS, NX-OS, [IOS XR](ios-xr.md) or Arista EOS and enter exact, comma-separated VRF names in **Route VRFs**. For a non-seed, **VRF triggers** accepts a plain VRF name for a route next hop or a scoped XR peer choice such as `ospf.red`. Read the conditional requests in the preview.

For [individual spanning-tree VLANs](vlan-queries.md), select Cisco IOS or NX-OS and enter comma-separated numeric IDs in **STP VLAN IDs**. The preview lists exactly which active device entries are required. In **VLAN queries**, inspect the source row and receipt. In **VLAN paths**, follow a supported chain or examine the reason a link was excluded.

Choose **Build inventory**. Add a name, individual IP, platform and optional transport for each target. Select whether to start with that device. Datasets are selectable and their [default scope](profiles.md) varies by profile. Applying a change edits the draft. **Save new inventory** writes a separate JSON file and selects it in the launcher. No device is contacted by the editor.

Choose **Session limits** to restrict [concurrent work by site and account](session-limits.md). Confirm the site memberships and effective limits in the live review. **Connections → Command timings** shows how much time was spent receiving data and processing each complete response.

You can also load an existing local JSON or UTF-8 CSV. The following is the RelayMap CSV schema. Example IPs are reserved for documentation.

```csv
name,host,platform,transport,port,seed,datasets,confirm_platform,disable_paging
core,192.0.2.1,cisco_nxos,ssh,22,true,version|inventory|interfaces|lldp,true,false
edge,192.0.2.2,arista_eos,eapi,443,false,version|hostname|interfaces|lldp,false,false
```

Only `name`, `host` and `platform` are mandatory. Separate dataset keys with a vertical bar, with no CLI arguments. An optional [via column](discovery.md) selects the evidence sources for each non-seed with the same separator. Boolean columns take `true` or `false`. Empty optional cells take the same defaults as JSON. All values are local collector settings. Do not put credentials in an inventory. Duplicate names, duplicate IP addresses, subnets, arbitrary commands, extraneous fields and invalid combinations are rejected.

**Important** — Review the [version command advisory](sessions.md#optional-platform-identification) before using the automatic detector or any profile that includes version. Review the [optional paging effects](sessions.md#pagination) before enabling that setting.

## Connect

To update a subset of a verified device run, open **Selective refresh** and choose the parent snapshot. The [refresh guide](refresh.md) explains which responses may qualify a conditional target and how to distinguish retained evidence.

1. Choose **Live collection**, select the inventory and choose a private local output folder. Only collect from devices that you administer or have approval to inspect.
2. Provide trusted OpenSSH host keys for SSH targets. HTTPS uses verified server certificates. If needed, select a local CA bundle. See [vendor API evidence and limits](vendor-api.md).
3. Choose **Review plan**. Read the IPs, trust checks, transports, conditional branches, session effects and exact operational commands. Enter each selected read-only login. After reviewing the last group click **Connect and collect**.
4. Inspect **Connections** first. Separate authentication and transport problems from rejected commands and unrecognized output. A coverage badge is scoped to requested tables. It cannot establish network health.

Clicks on **Campus demo**, **Change lab**, **Response files**, **Cisco toolkit**, **Open snapshot** and **Compare snapshots** only use local data. The two direct-device import formats have different evidence requirements. See [plain file layout](collection.md) and [indexed archive requirements](toolkit.md).

## Handle a stopped collection

Use **Recover collection** to retrieve completed command responses. The app reads the unsealed folder without contacting any devices. In a new run, set **Recovery (optional)** to the verified recovery folder and supply the original inventory. Review [what will be retained or repeated](recovery.md). For large tables the [paged evidence guide](large-tables.md) explains bounded CLI queries and raw file verification.

## Review two snapshots

In **Compare snapshots**, select the current run folder and an optional baseline run folder. Attach a local checks file if desired. The new report directory contains `report.html`, `workspace.json` with input IDs and digests, and any comparison and evaluation records. It does not change either original. To rebuild a comparison, retain the input runs. The built-in change lab also includes both original runs for re-verification.

```powershell
relaymap lab --out runs/change-lab
relaymap workspace runs/change-lab/after --before runs/change-lab/before --rules examples/lab/checks.json --out runs/review
```

The lab intentionally includes a failed condition. The CLI writes the report and returns **3**. Check `workspace.json` and then open `report.html` locally. Parsed tables and identifiers are embedded in this file. Keep it private when it contains real data.

## Check an expectation

Discover the actual parser columns with `relaymap fields PLATFORM DATASET`. The [lab checks](../examples/lab/checks.json) illustrate exact selection. For example, these are local rule properties using the pinned IOS port template's actual `status` and `port` keys.

```json
{
  "checks": [
    {
      "name": "Floor uplink is connected",
      "platform": "cisco_ios",
      "dataset": "ports",
      "column": "status",
      "test": "equals",
      "expect": "connected",
      "where": {"port": "Gi1/0/24"}
    }
  ]
}
```

Each check applies to every listed device of the selected platform unless you provide a `devices` array of exact inventory names. Filters are exact, case-sensitive string matches. Tests are `equals`, `not_equals`, `contains`, `one_of`, `at_least` and `at_most`. Thresholds require integer expectations and integer column values. `contains` supports string substrings and exact list membership. No expressions are executed.

A contradictory comparable row fails the device check. Absent devices, missing captures, empty selections and noncomparable values remain unknown. No matching rows never count as a pass. Reports retain a bounded sample of up to twenty non-passing row references per evaluation. The original tables remain available in the device inspector.

An accepted reply copied from an earlier completed transaction into a **continued** run cannot pass or fail a current check. This also applies to a completed reply in a direct offline Files **recovery**. The output identifies the exact saved result, raw reply digest and recorded recovery origin. Selectively retained devices still report `not_refreshed`. Independently current rows still evaluate; missing or rejected replies keep their original reasons. These checks do not observe current devices.

```powershell
relaymap check runs/change-lab/after examples/lab/checks.json
relaymap assurance runs/change-lab/after
```

For a completed Files continuation, `assurance` retains the stored
`dataset_coverage` counts and original review findings. Use the separate
`current_assignment` section for saved positions assigned to this run
versus selectively retained or continued. The command exits 2 when an
earlier assignment participates, even if all stored tables parsed and
no finding was reported. The numbered review sources describe the exact
native receipts, not new findings or physical causes. Unbound review
sources are not current evidence. The original sealed HTML remains a
historical report and is not rewritten. No packet delivery or live state
is established by an assigned saved receipt.

**Review** lists candidates from built-in evidence checks, such as conflicting address observations and one-sided links. **Intent checks** evaluates your explicit expectations. Neither implies the private IP Fabric rule engine was reproduced.
