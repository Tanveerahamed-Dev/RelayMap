# Cisco Viptela and vEdge collection

Choose the explicit `cisco_viptela` profile for the four reviewed CLI tables. It supports SSH with a pinned host key and offline response files. Automatic platform selection, terminal setup, privilege changes, IOS XE SD-WAN commands and SD-WAN Manager API calls are outside this profile.

## Try two display formats

Choose **Routing demo**, enable **Explore vEdge control connections and VPNs**, and select **Run vEdge demo**. In the report, open **SD-WAN**. On the first OMP row, compare the two local transport colors for one peer. Under **ARP by VPN**, search for `198.51.100.55`. The two rows have different interfaces, VPNs and MAC addresses. Inspect **Review** to see both sides of an identity conflict and a different peer that has no observed control record.

```powershell
uv run --locked relaymap plan examples/vedge/inventory.json
uv run --locked relaymap vedge-demo --out runs/vedge
uv run --locked relaymap vedge runs/vedge --table omp_peers
uv run --locked relaymap vedge runs/vedge --device branch-01 --vpn 10 --table arp
uv run --locked relaymap inspect runs/vedge branch-01 control_connections
uv run --locked relaymap discovery runs/vedge
Invoke-Item -LiteralPath .\runs\vedge\report.html
```

The [simulation](../examples/vedge/README.md) is intentionally incomplete. The demo and overall review return 2. The branch-01 VPN 10 review returns 0. An invalid request or verification failure returns 1. Optional `--expected` compares a separately retained snapshot digest. A table selection limits the displayed records. The review count and exit code describe the selected device and VPN scope.

| Table selector | What to inspect |
| --- | --- |
| `omp_peers` | Peer address, type, site, domain, optional overlay and reported route counts |
| `control_connections` | Peer system IP, transport, reported direction of color, state and local or remote endpoints |
| `interfaces` | VPN, interface, address, administrative and operating state, traffic counters |
| `arp` | VPN, interface name, IPv4 address, MAC and the observed timer fields |
| `coverage` | Selected, missing and earlier source tables with their response hashes |
| `review` | Contradictions, unsupported associations and missing data |

## Evidence rules

- An OMP row is compared only with control observations on the same reporting device. The peer address, peer type, site and domain must agree for an unambiguous comparison. Multiple control records can relate to one OMP peer. [Cisco describes the distinction between OMP sessions and transport connections](https://www.cisco.com/c/en/us/td/docs/routers/sdwan/command/sdwan-cr-book.pdf#page=362). A control record without a corresponding OMP row can be expected for other kinds of peers. No live reachability or packet forwarding follows from these observations.
- Repeated peer records are retained separately. A single IP carrying inconsistent peer attributes produces a conflict. Unusable or missing system IDs cannot establish a match. Matching rows with a non-up state are explicitly flagged. An absent overlay ID stays unknown. Counts use the device's received, installed and sent order. They are never added across sessions or overlays.
- A neighbor can be associated with an interface only when the reporting device, VPN and complete interface label match. Reused addresses in different VPNs remain separate. VPN IDs are not converted into VRF names or global next-hop ownership. The **Endpoint lookup** and **IP addresses** views expose the VPN separately.
- The report shows up to 12 linked source references per row and the total count. Above 12,000 Viptela rows in one snapshot, the relationship view offers coverage only. Inspect full tables with **Technology tables** or use the CLI with an exact device selection. Earlier evidence remains visible but is identified as such.

## Limit discovery to an observed VPN

An operator can enable the local `arp_vpn.N` evidence selector on an already listed non-seed. Enter one or more explicit IDs in **vEdge ARP VPNs** in **Build inventory**. Check **Evidence sources** as well. Multiple selected sources are alternatives. To require one VPN only, clear other choices such as LLDP and CDP. The [example](../examples/vedge/inventory.json) uses VPN 10 alone.

The selection never produces a new command. It examines the received ARP table. A generic ARP selector alone cannot activate a Viptela observation. Control, OMP and overlay endpoint addresses never grant a new session. Accepted IDs are canonical decimal values through 65535, with up to 32 explicit VPNs per listed target. [Cisco documents the transport and management VPNs](https://www.cisco.com/c/dam/en/us/td/docs/routers/sdwan/configuration/config-17-2.pdf#page=179) and [the service VPN ranges](https://www.cisco.com/c/dam/en/us/td/docs/routers/sdwan/configuration/config-17-2.pdf#page=186). The receipt identifies the exact original row and command-response digest. An ARP record alone cannot establish the identity or physical location of its subject.

## Command and field provenance

Each literal in the [command catalog](profiles.md#cisco_viptela) is supported by the [Cisco operational command reference](https://www.cisco.com/c/en/us/td/docs/routers/sdwan/command/sdwan-cr-book/operational-cmd.html) and the [pinned NTC command index](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/index). The [corresponding raw examples and YAML](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/cisco_viptela) cover five inputs and 44 rows. RelayMap checks every printed cell independently before accepting the template output.

Cisco's example displays differ from those fixtures. The interface example omits the tracker column. Its OMP example omits the overlay column. The vEdge control example has the additional printed headings `LOCAL COLOR`, `PROXY` and `CONTROLLER GROUP ID`. These literal labels are retained. They are not a guessed API schema. The indexed display has a separate remote color, index and organization. Missing fields remain absent. The [parser](../relaymap/vedge_tables.py) refuses unrecognized header combinations, truncated rows and malformed numeric fields.

The [source verifier](../tests/verify_vedge_samples.py) reads a local clone containing the pinned NTC revision and a directory of plain-text displays from the public Cisco reference. For each of the four command examples, save the heading lines, separator and all rows after the prompt in a text file named for its table selector. Save the incomplete indexed controller form under `partial_control.txt` to test refusal. The verifier compares normalized line fingerprints and the printed field order. Whitespace between cells is normalized for the reference fingerprints. If the publication changes, review the replacement examples before changing those fingerprints. No documentation downloads are needed for the built-in synthetic tests.

```powershell
python -m unittest tests.test_vedge -v
python -m tests.verify_vedge_samples PATH_TO_NTC_CLONE DIRECTORY_OF_TEXT_EXAMPLES
```

Two additional loopback SSH tests use synthetic values in both header layouts. These results establish the tested parser, transport and saved-file behavior. They do not qualify a physical router, a specific live firmware or a controller service.
