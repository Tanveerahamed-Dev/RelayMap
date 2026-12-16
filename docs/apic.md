# Cisco ACI collection through APIC

Start with **Cisco APIC → Cisco DevNet example** in the Windows app. Open **ACI fabric** and pick an endpoint. The report links each conclusion to the selected properties, original positions and SHA-256 digests. This workflow never logs in to the leaves, spines or discovered hosts.

## Evidence for the example and requests

- The [synthetic ACI example](https://github.com/CiscoDevNet/network-sketcher-cisco-extension/blob/97bfd108cb0b16aa2d35cd2991d60de7af551d7a/aci_converter/Input_data/sample_export.json) provides 36 top-level objects and 29 child objects. The [local copy](../examples/apic/sample_export.json), [license](../third_party/network-sketcher-cisco-extension/LICENSE) and [notice](../third_party/network-sketcher-cisco-extension/NOTICE) are byte-identical to the pinned source. SHA-256 of the example is `7c56a65ad342747881ae63ca071fbcf224dec9268c8c5d12d854fd98ab559927`. The special comment and nonnumeric count are accepted only for these bytes as a local export.
- The Cisco DevNet [request construction](https://github.com/CiscoDevNet/network-sketcher-cisco-extension/blob/97bfd108cb0b16aa2d35cd2991d60de7af551d7a/aci_converter/src/fetch_from_apic.py#L57-L71), [class reader](https://github.com/CiscoDevNet/network-sketcher-cisco-extension/blob/97bfd108cb0b16aa2d35cd2991d60de7af551d7a/aci_converter/src/fetch_from_apic.py#L93-L114) and [class selection](https://github.com/CiscoDevNet/network-sketcher-cisco-extension/blob/97bfd108cb0b16aa2d35cd2991d60de7af551d7a/aci_converter/src/fetch_from_apic.py#L128-L152) support ten fixed GET paths. The exporter also demonstrates the aggregate `totalCount` and `imdata` envelope. Its tenant subtree request is outside RelayMap’s live scope.
- The narrow [tenant list request](https://github.com/CiscoDevNet/netprog_basics/blob/a8c75a16c30889f723d094e8df0bb5decb06f0f7/postman_config/Network%20Programmability%20Basics.postman_collection.json#L43-L56) comes from a separate published Cisco DevNet collection. This eleventh GET returns a tenant list for this workflow. Nested policies are available only from an explicitly provided export. Live firmware, user permissions and body shapes on an actual APIC are **not verified**. An example proves the spelling it contains. It does not guarantee every release or deployment will accept it.
- Cisco’s [REST API guide](https://www.cisco.com/c/en/us/td/docs/dcn/aci/apic/all/apic-rest-api-configuration-guide/cisco-apic-rest-api-configuration-guide-42x-and-later/m_using_the_rest_api.html) describes the object representation and session handling. [IP Fabric’s APIC discovery page](https://docs.ipfabric.io/main/IP_Fabric_Settings/Discovery_and_Snapshots/Discovery_Settings/Vendors_API/Cisco_APIC/) distinguishes controller and device access. RelayMap implements a separate controller workflow. Its local options, scope file, tables, statuses, matching rules and report fields are defined here. They are independent of vendor protocols.

### Selected requests

Each selected class is read once, in the order shown by the local plan. The same property names are used in archived replies. An empty optional result records zero objects. A missing reply, rejected shape or incomplete count stops processing. The first class must provide at least one node. The sample property list limits what the collector stores.

| Class | GET path | Selected attributes |
| --- | --- | --- |
| `fabricNode` | `/api/class/fabricNode.json` | `dn`, `id`, `name`, `role`, `model`, `serial` |
| `fabricNodeIdentP` | `/api/class/fabricNodeIdentP.json` | `dn`, `nodeId`, `name`, `role`, `serial` |
| `topSystem` | `/api/class/topSystem.json` | `dn`, `name`, `role`, `podId`, `version`, `oobMgmtAddr`, `address` |
| `lldpAdjEp` | `/api/class/lldpAdjEp.json` | `dn`, `sysName`, `portDesc` |
| `fabricExplicitGEp` | `/api/class/fabricExplicitGEp.json` | `dn`, `name` |
| `fabricNodePEp` | `/api/class/fabricNodePEp.json` | `dn`, `id` |
| `vpcDom` | `/api/class/vpcDom.json` | `dn`, `id` |
| `fvTenant` | `/api/node/class/fvTenant.json` | `dn`, `name` |
| `fvCEp` | `/api/class/fvCEp.json` | `dn`, `mac`, `encap` |
| `fvIp` | `/api/class/fvIp.json` | `dn`, `addr` |
| `fvRsCEpToPathEp` | `/api/class/fvRsCEpToPathEp.json` | `dn`, `tDn` |

### Export-only hierarchy

Each nested record retains its position inside the parent’s children array. A child at the wrong level is rejected. The [source browser](command-sources.md) lists the full property paths for all 30 classes and all 82 selected attribute bindings.

| Class | Parent | Selected attributes |
| --- | --- | --- |
| `fvCtx` | `fvTenant` | `rn`, `name` |
| `fvBD` | `fvTenant` | `rn`, `name` |
| `fvRsCtx` | `fvBD` | `rn`, `tnFvCtxName` |
| `fvSubnet` | `fvBD` | `rn`, `ip`, `scope` |
| `fvAp` | `fvTenant` | `rn`, `name` |
| `fvAEPg` | `fvAp` | `rn`, `name` |
| `fvRsBd` | `fvAEPg` | `rn`, `tnFvBDName` |
| `fvRsCons` | `fvAEPg` | `rn`, `tnVzBrCPName` |
| `fvRsPathAtt` | `fvAEPg` | `rn`, `tDn`, `encap` |
| `fvRsProv` | `fvAEPg` | `rn`, `tnVzBrCPName` |
| `vzFilter` | `fvTenant` | `rn`, `name` |
| `vzEntry` | `vzFilter` | `rn`, `name`, `etherType`, `prot`, `dFromPort`, `dToPort` |
| `vzBrCP` | `fvTenant` | `rn`, `name`, `scope` |
| `vzSubj` | `vzBrCP` | `rn`, `name` |
| `vzRsSubjFiltAtt` | `vzSubj` | `rn`, `tnVzFilterName` |
| `l3extOut` | `fvTenant` | `rn`, `name` |
| `l3extRsEctx` | `l3extOut` | `rn`, `tnFvCtxName` |
| `l3extLNodeP` | `l3extOut` | `rn`, `name` |
| `l3extRsNodeL3OutAtt` | `l3extLNodeP` | `rn`, `tDn`, `rtrId` |

## Reproduce the offline example

From the source checkout in PowerShell, choose a new directory for each output. In the portable build, use the extracted RelayMap folder and replace `uv run --locked relaymap` with `.\RelayMap-CLI.exe`. The arguments below are local RelayMap commands.

```powershell
$run = uv run --locked relaymap apic demo --out runs/aci | ConvertFrom-Json
uv run --locked relaymap replay runs/aci --expected $run.sha256
uv run --locked relaymap apic evidence runs/aci --table coverage --expected $run.sha256
uv run --locked relaymap apic evidence runs/aci --table endpoints --expected $run.sha256
uv run --locked relaymap apic evidence runs/aci --object 37 --expected $run.sha256
uv run --locked relaymap apic check-input runs/aci 1 examples/apic/sample_export.json --expected $run.sha256
Invoke-Item -LiteralPath .\runs\aci\report.html
```

The demo, replay and evidence commands return 2 because three endpoints have no reported path. A successful input check returns 0. A digest mismatch returns 1. Save the snapshot digest separately before moving or archiving a run.


- In **Endpoints**, open `00:de:ad:00:01:01`. Follow the ten object references. Select object 37 to see the App group, its position under the tenant and its parent application. The receipt shows one digest of the exact original file and another of the saved projection. The browser checks either selected file locally. The CLI input check also rebuilds the selected properties and positions.
- In **Groups**, search for `Web`. The two groups belong to Shop and Shop2. Only one has a configured path. None of the three Web endpoints has a path observation. Look in **Contracts** for the two consumer references, one provider and one filter reference. The recorded filter contains a service name. RelayMap preserves it without converting it to a port number or predicting policy enforcement.
- In **LLDP**, open a reporting node to inspect its source. The peer name can match a unique node, but a port description alone does not prove a reciprocal link. There are five directional reports and no asserted physical links. Management addresses never enter a login queue.
- In **Objects**, select a class or search all selected fields. Each local object number refers to one receipt and a one-based position at each level, including any skipped entries. The detail view also displays zero-based array indices. CLI object numbers, request numbers and evidence references start at 1. Output offsets for `--offset` start at 0. Use `--limit` for 1 to 10,000 records per page.
- In **Coverage**, zero means an accepted class response contained no objects. An absent class in an export has unknown coverage. Rejected responses, unselected classes, export-only classes and steps never reached are different states. A node table count and a class count measure different things. The example projects 65 objects into 16 node tables with 19 rows and separate fabric observations.


### Trace one exact saved ACI projection

Use the same original fictional export and the separately kept snapshot
SHA-256. This command uses local files only. It does not access APIC or
issue a device command. It does not open a browser.

~~~powershell
relaymap apic projection-receipt runs/aci --receipt 1 --object 34 --expected $run.sha256 --input examples/apic/sample_export.json --report "APIC projection trace.html"
~~~

The selected global object and receipt-local object both have ordinal
**34**. The class is **fvRsBd**, under **fvAEPg**. Its source position
**[24, 4, 1, 1]** is a top-level export index and three child indexes,
not a text line or a page from a controller. Present field names are
**rn** and **tnFvBDName**. No attribute values, controller address or
source paths are in the report.

The original input SHA-256 and canonical projection SHA-256 are
separate from the selected receipt chain link, exact receipt file
SHA-256 and whole-run chain tail. A plan scope digest is not the capture
journal plan digest. A match proves only the submitted bytes and their
projection under the reviewed local schema, not device identity,
acquisition time or a complete fabric.

Without `--input`, the selected saved projection can verify, but the
original has not been checked again. A selected class file with zero
objects remains verified empty. A class not seen in the export is not
proof of zero. An earlier or unsupported capture, rejected or unvisited
receipt, or object from another receipt never becomes selected evidence.
A selected original that does not match the receipt fails; fix the source
choice rather than replacing the expected digest. The report is written
only to a new local file outside the snapshot.

- **0:** The selected original reproduced the stored projection and the
  requested object, if any. The example run itself remains marked incomplete.
- **2:** Only the stored projection verified, or the selection is held.
  Read the specific reason. CLI usage errors also use the argument parser's
  exit code and do not output a receipt.
- **1:** A required digest, file or proof failed. Do not use that result.

This trace explains saved ACI projection only. It does not establish
a physical link, an enforced contract, working forwarding or any FTD
parser behavior.

## Use existing files

Open **Saved ACI export** to import one supported file. Use **Saved class responses** with a [local selection](../examples/apic/scope.json) and a directory containing one JSON file per selected class. The plan displays each exact local filename. The synthetic example is one combined export. Passing it as a class response is intentionally rejected.

```powershell
uv run --locked relaymap apic import-export examples/apic/sample_export.json --out runs/aci-export
$plan = uv run --locked relaymap apic plan examples/apic/scope.json | ConvertFrom-Json
$plan.requests | Format-Table ordinal, class, path, file
uv run --locked relaymap sources build --plan examples/apic/scope.json --out runs/aci-sources
```

For an existing directory, use `apic files SCOPE_JSON REPLY_DIRECTORY --out NEW_DIRECTORY --plan-sha256 DIGEST`. Replace the capitalized arguments with the local paths and reviewed plan digest. These are placeholders for RelayMap inputs. There is no connection in this mode. The expected shapes are deliberately narrow.

- UTF-8 JSON with exactly `imdata` and a decimal-string `totalCount` equal to the number of top-level objects. The pinned example has its own exception. A single class response must contain only the selected class. A class reply with a nonempty child list is outside this workflow. Some valid controller representations can therefore be rejected.
- Each known object must have a single class key and an `attributes` object. Selected properties must be printable strings up to 1,024 characters. Top-level objects need a distinguished name. Children need a relative name and a supported parent. Each node needs an ID, name and role. Unknown export subtrees are counted as omitted. Other attributes are discarded before saving.
- Per input, the reader accepts up to 12 MiB. A single saved projection can be up to 32 MiB. The combined projection limit is 64 MiB, with at most 60,000 selected objects, 4,096 nodes and nine levels. The shared snapshot limit of 128 MiB still applies to the complete derived result. A failed seal is incomplete. Never treat partial files as a verified report.

## Review an authorized HTTPS collection

Choose **Build APIC plan**. Enter a single controller IP and HTTPS port and select only the necessary classes. New plans start with nodes only. Member records require the explicit pairs class first. Endpoint IPs and paths require endpoints first. Save a new JSON file and inspect the exact paths in **Command sources → Use selected APIC scope**.

Choose **Live HTTPS** only for your own authorized controller. The example uses a documentation address and is blocked for live use. Review the entire target, selection, trust and possible scope. A single GET can return all visible records of a class. Provide the value of an existing read-only session cookie in the masked prompt. Do not enter the cookie name, additional cookies or a header line. No login, token creation, body, query, fallback host, automatic paging, redirect or retry is implemented.

On the CLI, inspect `apic plan SCOPE_JSON` offline. For approved live use the local syntax is `apic collect SCOPE_JSON --plan-sha256 DIGEST --out NEW_DIRECTORY`. The digest is from that review. `--ca-file PEM_FILE` selects a trust bundle instead of system trust. Use `--timeout SECONDS` for the per-exchange setting from 1 through 180, default 20. The single-controller plan digest covers the fixed selection and controller. The CA digest and timeout are recorded separately. Check them at the time of use. TLS requires certificate verification for the selected IP. The session value is excluded from the plan, command arguments, receipts and reports. Responses reflecting that value in raw bytes or selected string values are rejected.

The first failure stops the sequence. Check **Receipts** and **Coverage**. Use `status RUN` on an interrupted folder and `recover RUN --out NEW_DIRECTORY` to rebuild the committed prefix without any network use. Review recovered snapshots separately. Local receipts chain to their recorded plan. These hashes detect inconsistencies and provide no proof of authorship. Offline replay alone cannot establish the original body contents, physical device identity or the operation of a remote controller. Keep your original input privately if an independent body check matters.

## Association limits

The binding checks are conservative local rules derived from the pinned sample. They are **not verified** across APIC releases. The collector accepts identified nodes with IDs consistent with their recorded path. System records must agree on node path, name, role and pod. Membership needs node ID, serial, role, name and consistent recorded membership identifier. Duplicate owners, duplicate references and inconsistent child names are held for review. Policy links stay within the same tenant. Group identity includes application and full group path.

A matching endpoint path needs an explicit endpoint observation, uniquely owned group, matching configured target and encapsulation, a matching explicit group, two member IDs and two corresponding leaf records in the same pod. The adapter does not infer a path from a configured group, an address alone or a MAC match in another group. Other path forms remain visible as observations. Raw selected subnet, Layer 3 external and vPC domain objects are searchable. No subnet reachability, external routing or vPC health conclusion is made.

[Discovery history](history.md) keeps HTTPS, class files and combined exports separate. Class captures are scoped by controller IP and port. An export does not establish its origin, so its input digest separates it from other exports. The ordinary comparison covers node tables only and refuses changed controller origins or class selections. Use a [mixed collection](batch.md) to retain this controller’s results alongside device sessions.

## Check the implementation independently

Use original public files at the revisions linked above. Put `fetch_from_apic.py`, `sample_export.json`, `LICENSE`, `NOTICE` and the linked Postman collection saved locally as `tenant_collection.json` into a private directory. Run `uv run --locked python -m tests.verify_apic_sources DIRECTORY` from the checkout. This offline verifier checks Git blob identities, parses the published client as syntax without executing it, verifies the tenant list GET, walks every sample position and checks the entire property index. The [TLS tests](../tests/test_apic_wire.py) derive class simulations from that example and exercise only a loopback server. The [offline tests](../tests/test_apic.py) include missing classes, ambiguous owners, duplicate records, changed receipts, selection boundaries and prefix recovery. Neither the tests nor the synthetic sample establish live compatibility.
