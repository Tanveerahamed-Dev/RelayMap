# Catalyst Center file example

These files use selected keys and types from the [pinned 2.3.7.9 response schemas and examples](../../docs/catalyst-center.md#operation-and-column-sources). All example values are synthetic. No real device export, issued access token or device CLI is included.

`scope.json` is a RelayMap selection. The collector refuses live use of this example address. The other ten files represent responses to bodyless GETs, in the order below. Save original pages under these local file conventions for an offline run. The number after a page name is the one-based offset, not the ordinal request number.

| Request | Input | Expected result |
| --- | --- | --- |
| 1 | `device_count-before.json` | 3 visible devices |
| 2 | `devices-1.json` | First 2 devices |
| 3 | `devices-3.json` | Final device |
| 4 | `device_count-after.json` | Count still 3 |
| 5 | `interface_count-before.json` | 5 interfaces |
| 6 | `interfaces-1.json` | First 2 interfaces |
| 7 | `interfaces-3.json` | Next 2 interfaces |
| 8 | `interfaces-5.json` | Final interface, no matching inventory owner |
| 9 | `interface_count-after.json` | Count still 5 |
| 10 | `topology.json` | 4 nodes and 3 reported links |

Run `uv run --locked relaymap catalyst demo --out runs/center` in the project root. Expect 3 managed devices, 2 corroborated controller links, 4 review items and exit status 2. The [operator guide](../../docs/catalyst-center.md) explains the controls, file digests and evidence checks.

Do not put network data inside this example directory. The Windows build and wheel include it.
