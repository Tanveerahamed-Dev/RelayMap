# RelayMap offline evidence lab

Run this exercise before you point RelayMap at your own saved files. It uses
only the included fictional network. It does not open a device or require
credentials.

## Start

From the repo root, with the locked dependencies installed:

~~~powershell
uv run --locked relaymap evidence-lab --out "runs/evidence-lab"
~~~

Choose a new output directory. Open **index.html** in it. Keep the entire
directory together: **before**, **after**, **selective**, **review.json** and
**index.html**. The three nested reports and the main page work offline.

1. **Verify the source.** Check 51/51 datasets in Before, 49/51 in After,
   and 51/51 in Selective replay. The last number includes inherited results.
2. **Follow one projection.** Open the IOS XE version witness for floor-01.
   Find Vlan10 in the normalized address evidence. Its saved source row has
   an address but no prefix length.
3. **Change one input.** Compare the three independent questions in the
   matrix. The After RIB result stops at no captured route. That answer does
   not invalidate the qualified local ARP/FDB witness.
4. **Check age and scope.** The Selective replay reuses replies for all but the
   core. A previous exact witness is not a current one. Compare the mixed
   neighbor hop against the two original port receipts.
5. **Review the next action.** Look for the precise input or scope that led
   to an inconclusive result. Do not infer a failed link, blocked firewall,
   successful service or direct attachment from these saved observations.

The expandable evidence cards contain parsed values and one-based row
locators rather than original response bodies. The Endpoint card also
contains physical line numbers from the strict raw audit, where supported.
This view does not add parser commands or alter the original sealed reports.

## Reopen the exercise

Copy the **sha256** value printed at creation to a location outside the
exercise directory. Move the entire directory if you like. Then check it
from a fresh terminal:

~~~powershell
uv run --locked relaymap evidence-lab --verify "runs/evidence-lab" --expected SHA256
~~~

The command checks the three snapshots and their reports, the selected
refresh's retained records against the actual parent, and every byte of the
rebuilt review. It does not write or refresh any data. Without **--expected**,
it proves that the local files agree, not that a separate source supplied
the exact same snapshot. The creation command uses the packaged fictional
inputs. Reopen validates the saved file shapes and local consistency; it
does not use a cryptographic signature or identify the data's author.

**Exit 0** means that the exercise was built or verified. Individual evidence
cards can deliberately be incomplete. **Exit 1** means argument, integrity or
local file error. A partial folder from an interrupted write is not ready;
build into a fresh folder.

See [Reading the evidence](analysis.md) for individual CLI lookups,
[Selective refresh](refresh.md) for lineage, and
[Portable qualification](portable-qualification.md) for the native Windows
test boundary.
