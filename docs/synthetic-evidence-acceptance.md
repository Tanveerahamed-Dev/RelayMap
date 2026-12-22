# Proposed offline synthetic evidence verdict contract

This is a design and acceptance fixture, not an implemented application-flow engine. The [existing analysis guide](analysis.md) remains the authority for current RelayMap behavior. This proposal does not add discovery, connection, packet processing, network-policy evaluation, or live-device operations.

## Evidence boundary

Each case has four abstract, required observations. A record describes only its own observation, with an explicit currentness flag. Values are synthetic, already-classified evidence claims, not inferred network behavior. Separate provenance verification is required before real evidence could be trusted; these fixtures do not exercise provenance, authentication or scope enforcement.

- **Supported** means all four required synthetic claims are independently supported without disagreement. It is not a claim of actual service delivery, operational readiness or approval.
- **Hold** means a required claim is absent, not current or disputed, without an independently established failure.
- **Block** means at least one independent required claim is established as failed. The other claims can remain unresolved; the failed claim does not resolve their uncertainty.
- Report the number of resolved required observations separately from the verdict. A duplicate agreeing record does not increment this count. A disagreement does not become a resolved failure. Reversing supplied record order must not change verdict or resolved count.

If evidence generation is interrupted or bounded, show that limitation separately; a partial result does not establish absence or success. Reopening a review must preserve its exact data and original result; new interpretation belongs to a new review. Do not inherit approval from an earlier identity or revision.

## Frozen fixture

See [synthetic evidence verdict cases](synthetic-evidence-verdict-cases.json). The nine independent cases contain the expected verdict and resolved observation count. Repeat every case with the evidence list reversed.

| Case | Expected verdict | Resolved / required |
| --- | --- | --- |
| all-supported | Supported | 4/4 |
| one-missing | Hold | 3/4 |
| disputed-only | Hold | 3/4 |
| independent-failure | Block | 4/4 |
| failure-plus-missing | Block | 3/4 |
| earlier-only | Hold | 3/4 |
| identical-duplicate | Supported | 4/4 |
| dispute-plus-independent-failure | Block | 3/4 |
| empty | Hold | 0/4 |

## Acceptance status

A standalone abstract reference check matched these nine expected pairs, including reversed order. RelayMap has not been changed to read this fixture, and no application tests, physical-device verification, scale benchmark or Windows release qualification are claimed. The fixture is intended for offline evidence-review regression planning only.
