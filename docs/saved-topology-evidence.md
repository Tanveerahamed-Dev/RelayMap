# Browse reviewed saved links and their receipts offline

The **evidence-topology** command opens a local, independently pinned
saved review and rechecks the original run and question set. It displays
only reviewed questions. It does not discover devices, show every saved
link, infer physical wiring or test traffic. The private HTML file uses
local links from the small diagram to evidence cards and an equivalent
list. It needs neither JavaScript nor a hosted service.

Try the stock fictional workshop. The import expects six of seven saved
input positions. The missing reply is intentional, not a CLI failure to
ignore when using other data. The review expects five recorded questions
and two held ones.

~~~powershell
relaymap import examples/lab/topology-inventory.json examples/lab/topology-captures --out "runs/Selected topology"
$s = (Get-FileHash -Algorithm SHA256 "runs/Selected topology/snapshot.json").Hash.ToLowerInvariant()
relaymap evidence-review create "runs/Selected topology" examples/lab/topology-review.json --expected $s --out "Selected topology review"
$r = (Get-FileHash -Algorithm SHA256 "Selected topology review/review.json").Hash.ToLowerInvariant()
relaymap evidence-topology "Selected topology review" "runs/Selected topology" --expected-review $r --expected $s --report "Selected topology evidence.html"
~~~

1. In the diagram or list, open the recorded detailed LLDP pair
   **floor-02 Gi1/0/24 ↔ core-01 Eth1/2**. Compare the separately pinned
   local and peer directions. The original physical label lines are
   **2 and 4** on floor-02 and **19 and 18** on core-01.
2. Find the reversed question in the list. It refers to the same two
   exact endpoints. It does not draw a second line or add confidence.
3. Open the separate IOS CDP pair for **island-west** and **island-east**.
   Read both directions and the explicit management-match source lines.
   An Entry address cannot substitute.
4. Find the two-hop held question and the one-sided evidence note. They
   remain visible but do not draw a line. The independent fact question
   is outside this selected topology view. Unasked links are not
   measured and are not declared absent.

For a review that already used a baseline, supply that same original
baseline using **--before** and its separately saved **--before-expected**
digest. Copy whole folders, not only visible output files. Recheck
using their expected digests in a fresh folder. Retained evidence stays
earlier. A current raw conflict with two distinct selected peers on the
same literal port can withhold a line without erasing the independent
receipts. Nothing is drawn if no selected pair qualifies. When a visually
bounded graph is not useful, the complete list is still available.

Exit **0** means at least one exact selected saved pair may be drawn.
It does not mean all questions are recorded. Exit **2** means no line
qualifies; the selected question list still has useful evidence or holds.
Exit **1** means input, integrity, or output failure. Use a new local
report file outside the review and original snapshots. The report uses
selected descriptive labels; do not give private labels to recipients
who should not see them. Windows access follows the output folder;
the source launcher and offline report are separate from qualification of
the native desktop on Windows.


The app-owned **Saved topology…** window opens the same pinned selected
review and provides a complete native keyboard list and receipt detail.
Enter exact pins and explicitly choose to read. The window does not
open a browser, write a report or start device collection. Use the
new-local-file CLI option above for the small SVG diagram. Headless
controller behavior was checked separately from a visible Windows run.
