# Move one saved RelayMap evidence project offline

Use **project-transfer** to move an already created **Evidence Review** with
the exact current run and, if it was used, its exact baseline. This packages
the original saved replies, parsed pages, replay files and detached report.
It is not an inventory export, a session recording, an upload or encryption.

Use only a folder that is appropriate for the data. The ZIP can contain
private device names, addresses, original device reply text and other details
in the selected evidence. Keep the ZIP and its digests separate from any
unapproved recipient. On Windows, file access is inherited from your selected
folder. RelayMap does not check that Windows permissions protect the files.

In the RelayMap desktop window select **Project transfer…** for the same
local export and reopen operations. The dialog does not act until you select
**Create verified ZIP** or **Verify and reopen ZIP**. It does not send or automatically
open files. To check the original project as you reopen its ZIP, use the
optional **Kept project index SHA-256** field. To verify an already
extracted whole folder, use the last CLI command in this guide.

## Save a new ZIP

Start from a verified **Evidence Review**. Keep the reported review, current
and baseline SHA-256 pins independently. Do not take them solely from files
inside the project if those files are the evidence you want to check. Use
the exact matching current and baseline folders and a new output name:

~~~powershell
relaymap project-transfer export "Saved Review" "Lab/after" --baseline "Lab/before" --expected-current $CurrentSHA --expected-baseline $BaselineSHA --expected-review $ReviewSHA --out "Field Evidence.zip"
~~~

For an original one-run review, omit **both** baseline arguments. Choose a
spare local output path outside all source folders, on a volume that supports
hard links (for example, NTFS). The ZIP is not placed at the output filename
until a separate staging copy has replayed. A ZIP that already exists is not
changed. Keep the reported **archive_sha256** (ZIP) and **index_sha256**
(`project.json`) separately. Neither proves who wrote the source files.

## Open again on an offline computer

With a compatible RelayMap build, choose the ZIP, supply the separate
archive digest, and choose a new folder on writable local storage. Do not use
an OS-managed network mount for these files:

~~~powershell
relaymap project-transfer reopen "Field Evidence.zip" --expected-archive $ArchiveSHA --out "Opened Field Evidence"
~~~

If you also kept the project index SHA-256 at creation, supply both digests
to check the exact intended project before extracting evidence:

~~~powershell
relaymap project-transfer reopen "Field Evidence.zip" --expected-archive $ArchiveSHA --expected-index $IndexSHA --out "Opened Field Evidence"
~~~

Keep the expected index digest apart from the archive or folder you will
check. It is the digest of **project.json**, not of **review.json**. The
archive digest remains required. A different valid project can have the
same saved snapshot digests and question counts. A mismatch does not create
the named output folder. Matching both digests identifies saved bytes; it
does not establish which revision is newer, approved, or current.

Open **Opened Field Evidence/review/index.html** only after successful
replay. **current**, **review** and, if supplied, **baseline** are distinct.
A transferred directory can be moved as a whole, including any empty
**tables**, **raw** or **journal** folders. To check it again without writing:

~~~powershell
relaymap project-transfer verify "Opened Field Evidence" --expected-index $IndexSHA
~~~

A successful transfer exits **0**, even if the saved review contains
questions that still need review. The `counts` in the receipt carry the
unchanged recorded/needs-review balance. An invalid pin, unavailable output,
changed input, incomplete project or unsupported archive exits **1** and does
not return a verified receipt. A failure after the final folder copy starts
can leave a **new incomplete folder**. Do not use it as evidence. Preserve
the original archive and retry into a different, unoccupied path; a partial
folder is never automatically deleted or replaced.

## What this operation includes

- One detached RelayMap saved review, one sealed direct schema-3 **files** or
  **toolkit** run, and its explicit optional comparison run. Direct recovery
  is supported only when its earlier source was one of those offline modes.
  This first transfer format does not accept live collection, API/controller
  runs, credentials, arbitrary ZIPs or accompanying ad hoc project files.
- Only the exact replay files named by those records. Extra workspace files
  are not copied. A transferred project verifies the whole expected tree,
  including originally empty directories. Do not open a ZIP from another
  source by substituting a digest from inside it.
- At most 4,096 paths, 96 MiB per payload, 256 MiB total payload and 260 MiB
  total archive. It uses a stored ZIP with its own strict index. Choose a
  smaller scope rather than truncate an input. Use the entire original
  review/output if it is within these bounds.

RelayMap can check file bytes and reconstruct supported results, not confirm
that the device, history, network state, physical connection or forwarding
was real. A hold in the original review remains a hold after reopening.
