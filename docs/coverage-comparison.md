# Compare the same reviewed coverage across two saved runs

**coverage-compare** applies one explicitly reviewed set of device, feature and
scope requirements to two saved snapshots. The operator retains both original
snapshot SHA-256 values separately. The input schema is exactly the existing
[coverage census](coverage-census.md) version 1 requirements file.

~~~powershell
relaymap coverage-compare "runs/Evidence Lab/before" "runs/Evidence Lab/after" "examples/lab/coverage-census.json" --before-expected BEFORE_SHA256 --after-expected AFTER_SHA256
~~~

Append **--report "Coverage comparison.html"** to open a self-contained
private report after the command. It shows both denominators, exact pins,
current vs earlier positions and separate attribution. Choose a new local
file outside both saved snapshot folders. There is no publisher or server.
Device labels intentionally appear; review them before sharing.
POSIX creation uses owner-only permissions. Windows inherits the containing folder's permissions; select an appropriately restricted local folder.

Use the exact digests printed during the lab build. The optional
**--expected-requirements** checks the order-independent canonical requirement
set. **--expected-requirements-file** checks the exact JSON byte file.
Neither digest makes the operator's chosen scope complete.

The bundled example preserves the three declared requirements and six input
positions: **6/6 Before → 5/6 After**. Floor-03's ARP input is no longer
recorded in the chosen run. Compared with **Selective replay**, the same
six-position denominator still exists and none of the selected positions
qualify as current. Earlier rows must not count as currently collected.

Each row reports:

- The **before** and **after** availability of each native role, including
  explicit omission, failure, unavailable and earlier evidence.
- Whether a displayed transition is **attributed** under matching recorded
  serial evidence and comparable collection bindings, or merely visible on
  the same entered device label. Different known serial sets or missing
  identity evidence can stop attribution without hiding either saved view.
- Separate prerequisite states and optional digest agreement. Matching
  bytes do not establish live sameness; a changed response does not define
  an interface or network change.

Exit **0** means both scoped availability views were compared; it does not
mean every input is covered. Exit **2** can mean the same snapshot was supplied
twice or a verified source/site boundary needs review. Both census sides
remain visible. Exit **1** means invalid requirements or failed file/run
integrity. No devices, recorded snapshots or inventories are modified.
