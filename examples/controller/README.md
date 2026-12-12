# Two-network Meraki simulation

This is a set of original, reduced test records using the [documented Meraki fields](../../docs/meraki.md). The IDs, addresses, network, memberships and results are fictional. They are not appliance captures. The demo organization is blocked in live mode.

Run **Meraki demo** in the desktop launcher. From the repository root you can instead run the following local commands.

```powershell
uv run --locked relaymap meraki demo --out runs/dashboard
uv run --locked relaymap meraki evidence runs/dashboard --table issues
uv run --locked relaymap workspace runs/dashboard --rules examples/controller/checks.json --out runs/dashboard-checked
Invoke-Item -LiteralPath .\runs\dashboard-checked\report.html
```

The first two commands return 2 for partial coverage. The last RelayMap command returns 3 because the supplied rules include a deliberate failure.

| Where to look | Expected finding |
| --- | --- |
| Devices | Four serials, including two devices with the same LAN IP and name on different networks. The viewer keeps them separate. |
| API requests | 18 imported response pages, no device sessions. Click a request and check its matching file under the run's `responses` directory. |
| Availability | Two online, one alerting, one unknown. The south network has no matching availability record. |
| Switch ports | Six unique serial and port pairs. One port lacks status evidence. A disabled or disconnected state is separate from a port's configured settings. |
| Neighbors | Four reports. One source-port disagreement stays unresolved. Another report comes from a disconnected port. The south switch has no neighbor records. |
| Collection gaps | Two dataset gaps across 22 device datasets. The 20 usable datasets contain 25 device rows. Network-level stack records are counted separately. |
| Controller review | Three review items cover the missing port record, source-port disagreement and down-port observation. |
| Intent checks | Three passes, one failure, one unknown. Only available on the report created with [checks.json](checks.json). |

To import the exact same original examples through the generic file workflow, choose **Dashboard files**, select [scope.json](scope.json) and this directory's `responses` folder. In the CLI use `relaymap meraki import examples/controller/scope.json examples/controller/responses --out runs/another-dashboard`. Run IDs, times and derived receipt hashes will differ.
