# RelayMap | Five-minute operator acceptance

Use the exact extracted example package and its **Start Here.html**. The
examples are fictional. **Pass** means the expected test result was observed
in this environment. Mark each unrun item **Not tested**, not pass. Do not
use this card as a score for commercial parity or an active network.

## 1. Five-minute check: saved evidence and reopening

Start the timer after extraction. Opening the three HTML pages does not
require a RelayMap installation, browser extension or Internet connection.
The last step does require the exact RelayMap CLI already installed offline.

| Check | Do this | Expected result | Your result |
| --- | --- | --- | --- |
| A. Open and find a change (about 1 minute) | Open **Start Here.html → Evidence lab → IPv4 RIB**. Compare **Before** with **After** for border-01 toward 198.51.100.55. | Before: one saved candidate from border-01 to core-01 through 198.51.100.0/24. After: **no captured match**, not a confirmed outage. Before: 51/51 saved replies parsed, After: 49/51. | Pass / Fail / Not tested |
| B. Find a raw witness (about 1 minute) | Open **Saved Review → local-arp-and-fdb → Receipts**. | floor-01, 192.0.2.1, VLAN 10 gives learned label **Gi1/0/24** for **02:00:00:00:00:01**. ARP **native row 2 / raw line 3**, MAC **native row 1 / raw line 3**. Both locators include the original reply SHA-256. The learned label is not physical attachment. | Pass / Fail / Not tested |
| C. Recognize a deliberate hold (about 1 minute) | In the lab, compare the **Selective replay** column with **Before**. Open the IPv4 RIB evidence and lineage. | Selective replay reports **51/51** parsed overall, but border-01’s source is **retained**. The current RIB answer is still **inconclusive**. A successful parser result is not proof of current scope or delivery. | Pass / Fail / Not tested |
| D. Move and reopen (about 2 minutes) | Keep the two original Lab runs unchanged. Copy the whole **Demo/Saved Review** folder to a new local name. Close the old report. Verify the copy in a fresh process using the exact values in **TRUSTED-EXAMPLE-DIGESTS.txt** below and open the copied index.html. | CLI exit **2** with JSON **integrity: verified**. The same saved-review digest appears. **Three recorded, three need review**. Review JSON and HTML bytes do not change. | Pass / Fail / Not tested |

The RIB row explains a change in observed route evidence. The local ARP/FDB
receipt independently anchors a learned label. One does not prove the other.
The paired forward/return, raw Nexus and modeled ACL examples are separate
outputs with separate affirmative or withheld outcomes.

### Copy and reopen in PowerShell

Run this from the extracted evaluation package. Use a new copy name. For
the exact installed Python kit, run the installed **relaymap** entry point,
or replace it with **python -m relaymap** using that same interpreter.

~~~powershell
$anchors = @{}
Get-Content -LiteralPath '.\TRUSTED-EXAMPLE-DIGESTS.txt' | ForEach-Object {
  if ($_ -match '^([0-9a-f]{64})  (.+)$') { $anchors[$Matches[2]] = $Matches[1] }
}
$copy = '.\Review copy'
if (Test-Path -LiteralPath $copy) { throw 'Use a new, empty copy destination.' }
Copy-Item -LiteralPath '.\Demo\Saved Review' -Destination $copy -Recurse
relaymap evidence-review verify $copy '.\Demo\Lab\after' --before '.\Demo\Lab\before' --expected $anchors['Demo/Lab/after/snapshot.json'] --before-expected $anchors['Demo/Lab/before/snapshot.json'] --expected-review $anchors['Demo/Saved Review/review.json']
"RelayMap exit code: $LASTEXITCODE"
Invoke-Item -LiteralPath "$copy\index.html"
~~~

Read the integrity field and counts, not just the exit code. A contradictory
expected SHA-256 returns **1** and does not produce a verified view. Use only
a disposable copy if you choose to check tamper refusal. Do not regenerate
the trusted expected values to make a modified copy pass.

## 2. Separate Windows and model score lines

| Gate | Procedure and expected outcome | Your result |
| --- | --- | --- |
| Windows native launch | On Windows x64 under a standard account, use the exact qualified interpreter/package instructions with Internet disconnected. Start the app itself, not a browser or CLI-only proof. Expect a RelayMap window in which **Evidence review…** opens a local child window. Record Windows version, Python version and package digest. | Pass / Fail / Not tested |
| App-owned project save, close, reopen | In **Evidence review… → Create local review**, select the two original run folders, and **request.json** from the supplied review. Select a new local output folder. Verify **three recorded, three need review**. Close the app, start a new process, choose **Verify saved review** and reopen it with the original inputs and saved digest. Expect the same projected questions and receipt anchors inside the app. | Pass / Fail / Not tested |
| Offline HTML and CLI workflow | Complete A–D above. A browser renders the optional HTML files; only the separately run CLI verifies their exact original inputs and expected digest. Do not count this as native launch. | Pass / Fail / Not tested |
| Modeled network outcomes | Verify the scope of both a positive and a hold. One raw-checked local port is not attachment. A saved RIB/FIB chain is not proof of ASIC state, ACL or NAT. A reviewed ACL model is not deployed policy. No test in this packet verifies a real flow, latency, return packet or application response. | Pass / Fail / Not tested |

Optional saved reply check: create the fictional **Reader Practice**
snapshot with **relaymap saved-command-demo --out "Reader Practice"**.
Keep its printed snapshot SHA independently. In the app's
**Evidence review… → Inspect a saved reply…**, choose the exact snapshot
and independent SHA. Enter floor-01, arp and native row 2, then **Read saved
receipt**. Expect saved result position 3, two native rows and names only
for row 2. The configured template has a digest different from the raw
reply SHA. Change the dataset to routes and reread: it was not selected,
so no native row or command echo. Close the inspector and confirm it returns
to the same Evidence review with no folder or output changes. A CLI or
headless controller pass does not pass this native line.

Optional regression check: open **Open exact literal relationships**
and **Open conflicting owner hold** from the same source package.
The original folders are **Demo/Reachability Diagnostic/Literal local egress**
and **Demo/Reachability Diagnostic/Competing owner**. In the first, the
source route and owner guard qualifies; the route-to-LLDP and route-to-local-
port checks both match recorded observations. In the second those two
cross-checks are held for a competing saved owner, while the independent
forward RIB, detailed LLDP and port/VLAN layers still show recorded
observations. Return RIB stays held in both. The ACL decision remains an
independent model, not evidence of attachment or live delivery. Record this
as a separate regression, not a timing or Windows result.

Typical order is to pass the offline workflow first, then test the Windows
launch and app-owned reopen on the intended customer-like Windows host.
The existing-Python kit is not a self-contained signed EXE. A fresh Linux
process or static Windows package inspection does not pass a Windows line.
