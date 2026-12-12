# Collect CLI text over a vendor HTTPS API

The API adapters are opt-in. Each request asks for a single command's text from the same [CLI catalog](catalog.md) with [extended tables](profiles.md). RelayMap creates no vendor account, enables no service, changes no device configuration and never tries a second transport. The response format is supported by public vendor clients. Live operation across models, releases and command subsets remains unverified.

## Select a transport

The following JSON is a **RelayMap inventory**, using documentation-only addresses. Replace the examples with the intended systems and confirm their TLS certificate identity. Omit the port for TCP 443. Other platforms require SSH.

```json
{
  "devices": [
    {"name":"spine", "host":"192.0.2.20", "platform":"arista_eos", "transport":"eapi", "datasets":["version","hostname","lldp"]},
    {"name":"leaf", "host":"192.0.2.21", "platform":"cisco_nxos", "transport":"nxapi", "datasets":["version","inventory","interfaces"]}
  ]
}
```

In the Windows launcher, choose **Live collection**, select the inventory and optional PEM CA file, then select **Review plan**. The CLI equivalents are

```powershell
relaymap plan ..\inventory.json
relaymap collect ..\inventory.json --username operator --ca-file ..\lab-ca.pem --out ..\runs\api
relaymap connections ..\runs\api
```

The client validates a TLS chain and the exact inventory IP. It uses system trust by default, or the explicitly selected PEM CA bundle. A device with only a DNS name on its certificate will fail IP verification. Basic authentication is sent on each command request only after TLS verification. Credentials are not stored in the plan or response metadata. Use an account authorized for read-only operations. Redirects, cleartext HTTP, proxies, disabled verification and automatic retries are unsupported. In mixed inventories add `--known-hosts` for the SSH devices. Each HTTPS device uses its [selected password account](accounts.md).

## Request and response evidence

| Adapter | Published contract | Source |
| --- | --- | --- |
| Arista EOS | HTTPS POST to `/command-api` with `application/json-rpc` and HTTP Basic authentication | [Arista ANTA endpoint and headers](https://github.com/aristanetworks/anta/blob/117518092f7540b3a5ae39ceb295153c5294ef2e/asynceapi/device.py#L73-L155) · [request and text extraction](https://github.com/aristanetworks/anta/blob/117518092f7540b3a5ae39ceb295153c5294ef2e/asynceapi/device.py#L449-L503) |
| Arista EOS | JSON-RPC 2.0 `runCmds`, version 1, format `text`, one literal command in `cmds`, generated string ID. Require the matching ID and one string `output` in the result. | [Arista client](https://github.com/aristanetworks/eos-mcp-server/blob/a86ba4568d171a16df7798e2ca3e5c8fdfddfa75/src/eapi/client.ts#L72-L150) · [public text fixtures](https://github.com/aristanetworks/anta/blob/117518092f7540b3a5ae39ceb295153c5294ef2e/tests/units/asynceapi/test__models.py#L207-L226) · [pyeapi](https://github.com/arista-eosplus/pyeapi/blob/6816d9e498f06d773fd97121b805dec198c9f6e2/pyeapi/eapilib.py#L353-L411) |
| Cisco Nexus | HTTPS POST to `/ins`, Basic authentication, JSON, version `1.0`, `cli_show_ascii`, no NX-API chunking. Request order, `sid` value, command input and output format follow Cisco's client. | [Cisco endpoint and version](https://github.com/cisco/cisco-network-node-utils/blob/3a6e4ce482777e93af6318f335e22c222b9e2728/lib/cisco_node_utils/client/nxapi/client.rb#L31-L34) · [ASCII selection](https://github.com/cisco/cisco-network-node-utils/blob/3a6e4ce482777e93af6318f335e22c222b9e2728/lib/cisco_node_utils/client/nxapi/client.rb#L152-L163) · [request fields and order](https://github.com/cisco/cisco-network-node-utils/blob/3a6e4ce482777e93af6318f335e22c222b9e2728/lib/cisco_node_utils/client/nxapi/client.rb#L255-L275) |
| Cisco Nexus | Require `ins_api.outputs.output` as an object or a one-element array, matching input, string code `200`, text body and end-of-command response. Accept `text/json` as well as `application/json`. | [Cisco response handling](https://github.com/cisco/cisco-network-node-utils/blob/3a6e4ce482777e93af6318f335e22c222b9e2728/lib/cisco_node_utils/client/nxapi/client.rb#L306-L367) · [Ansible NX-OS](https://github.com/ansible-collections/cisco.nxos/blob/62fabf83a49ed593275fb258d9677bc245b3911c/plugins/httpapi/nxos.py#L207-L266) · [public NX-OS example](https://github.com/cidrblock/pytest-integration/blob/3ae83089a010823ab9415579701098b6373fc217/tests/integration/fixtures/test_integration_roles.py%3A%3Atest_role%5Bnxos_acls%5D/ansible.netcommon.httpapi/00000.json#L2-L40) |

The implementation in [vendor_api.py](../relaymap/vendor_api.py) intentionally accepts a bounded subset of these wire formats. It rejects empty structured bodies, unsupported additional fields, malformed JSON, duplicate keys, mismatched IDs, XML, warnings and multiple results. A rejected exchange stops subsequent requests on that device. Some [NX-OS releases](https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/102x/programmability/cisco-nexus-9000-series-nx-os-programmability-guide-release-102x/m-n9k-nx-api-cli-101x.html) can return XML for large JSON output. Reported gaps require investigation.

A valid response saves the server JSON as `raw/<index>-<dataset>.json` and the decoded UTF-8 command output as the corresponding `.bin`. The journal binds both hashes, the request body digest and the JSON-RPC identifier where applicable. Replay reconstructs the request body offline, validates the response envelope again and compares the decoded text to the saved bytes before parsing. HTTP headers and failed response bodies are excluded. Treat both stored files as sensitive. A successful API response establishes receipt of a command result, not proof of a particular device-side authentication policy.
