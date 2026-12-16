# Observed capability matrix

This review compares code declarations with verified saved inputs. It must
not be used as a compatibility claim about a firmware build, a real fleet,
or a commercial digital twin.

Supply one to 24 explicitly named local snapshot folders and the expected
SHA-256 of each snapshot. Use different labels. Two labels for the same
verified snapshot do not count its observations twice.

Create a version-1 JSON file in a local folder. Set each relative folder
path from that file's directory, or supply an exact local absolute path.
Use your saved digest in each **expected_sha256** field.

~~~json
{
  "schema": 1,
  "snapshots": [
    {
      "label": "Before",
      "folder": "evidence-lab/before",
      "expected_sha256": "REPLACE_WITH_SAVED_SNAPSHOT_SHA256"
    }
  ]
}
~~~

~~~powershell
relaymap capability-matrix "runs/capability-inputs.json" --report "runs/Observed capability.html"
~~~

Open the new HTML file directly from disk. It does not need a server, browser
extension, JavaScript or Internet connection. The optional **--report** path
must be new, local, and outside every input snapshot folder. The report
shows the same denominators and state as the JSON without copying the
chosen folder paths or raw replies. Do not put sensitive values in your
own source labels if you plan to share the report.
POSIX creation uses owner-only permissions. On Windows the report inherits the local folder's permissions; use a folder with the access you intend.

**--expected-manifest** optionally checks a digest of the exact input JSON
saved somewhere else. Neither an adjacent checksum nor these labeled
source records alone prove origin or time. Paths and raw outputs are
not printed by the matrix. There are no network requests or new commands.
The inputs are limited to 24 labels and a combined 64 MiB of saved manifest
bytes, and the output is limited to 1,024 capability cells. An exceeded
scope cannot quietly become a complete matrix.

| State | Meaning |
| --- | --- |
| **declared / not_exercised** | This code release has a declared local binding; no supplied result exercised it. |
| **explicit_scope_selection** | A scoped local dataset was observed; it is not a default catalog operation. |
| **recorded** | One or more qualifying stored positions have current accepted native evidence, or a qualifying controller projection in the separate controller matrix. |
| **earlier_only** or **no_qualified_current_input** | The supplied recorded positions do not qualify as current for this cell. Read the coverage states. |
| **controller_projection** | The provider result is not a device CLI capture or proof of a direct parser. |

Counts describe stored **result positions**, not independent observations
or the number of physical devices. An accepted empty input does not mean
the network has no such data. There is one bounded evidence locator per
cell. Paged datasets keep their recorded manifest counts without reading
extra pages for display.

**Exit 0** means a recorded matrix for the supplied input shapes, not
complete coverage. **Exit 2** means the matrix is partial. **Exit 1** means
a wrong digest, unsupported manifest, missing input, or failed integrity.
For the exact requirements of a single network question, use the
[coverage census](coverage-census.md) instead.
