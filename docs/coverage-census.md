# Closed-scope feature coverage census

A successful snapshot can omit a required device or table. **coverage-census**
makes you declare that denominator first. It does not discover devices,
execute a command, or invent requirements from what happened to be captured.

## Run the local example

Build or open the [evidence lab](evidence-lab.md). The provided version-1
requirements file asks for the saved ARP and MAC table inputs for floor-01
and floor-03, and verified default-scope IPv4 route and interface inputs for
border-01. These are three explicit requirements and six native input
positions. Prerequisite or version gates are reported separately.

~~~powershell
relaymap coverage-census "runs/evidence-lab/before" examples/lab/coverage-census.json
relaymap coverage-census "runs/evidence-lab/after" examples/lab/coverage-census.json
relaymap coverage-census "runs/evidence-lab/selective" examples/lab/coverage-census.json
~~~

| Run | Covered / required current inputs | Reading |
| --- | --- | --- |
| Before | 6 / 6 | All requested inputs are recorded. |
| After | 5 / 6 | The requested floor-03 ARP reply is missing. The denominator stays six. |
| Selective | 0 / 6 | All six inputs are earlier retained observations, not current. |

To use your own saved scope, list one to 64 distinct triples: exact saved
device, goal (**endpoint** or **ipv4-rib**), and scope. Enter **null** for an
endpoint requirement. For a routing requirement, use the literal scope or
**'@unnamed'** for a literally unnamed table; null reviews only the base input
and does not claim an explicit routing scope. The requirements file never
contains device commands, credentials, paths to other inputs or live targets.

**--expected** compares an independently kept snapshot digest.
**--expected-requirements** compares the independently kept
**requirements_sha256**. This canonical digest pins the exact reviewed
requirements despite changes in their presentation or order.
**requirements_file_sha256** separately identifies the saved input bytes.

## Interpret the gaps

A recognized current empty response can cover its specific input position.
Missing, unselected, filtered out, not attempted, uncertain delivery, failure,
earlier evidence and a prerequisite that was never reached are different
results. A saved scope exclusion is shown only when its verified scope receipt
identifies that exclusion. Do not count only devices that reported rows.

- **0:** All positions and gates in this explicit scope qualify as
  **recorded_scope_complete**.
- **2:** The files verified, but one or more required inputs or gates are
  unresolved. Use **why-plan** for the per-device details.
- **1:** Invalid input or failed integrity. Do not rely on the result.

This census does not establish that the entire physical network is listed,
that every input was synchronized, or that a path or service works.
