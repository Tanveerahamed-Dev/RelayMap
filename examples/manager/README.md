# Simulated Manager export

Run `relaymap manager demo --out runs/manager` or choose **SD-WAN Manager** and **Simulated export** in the launcher. All addresses and identifiers in the [example](export.json) are illustrative. Keys and value types are drawn from the [verified public DevNet format](../../docs/manager.md#reproduce-the-public-source-checks).

Select the **central** row and **ridge** column of the BFD matrix. Two different transport colors have reciprocal observations and matching endpoints. The central and harbor records have opposite directions with different endpoint values. The ridge-to-harbor direction has no reverse match. Open **History** to review earlier records. These do not establish a current path.

This example has four systems, 37 records, two empty export groups and six review items. The [separate plan](scope.json) shows how three system IDs would select up to 13 GET requests. Its reserved Manager address is ineligible for live collection.
