# Assign accounts and check local trust

A RelayMap account is a **non-secret label** that binds a set of explicit devices to one login method. Use it to collect different sites or privilege domains in one run without reusing the same login everywhere. Only supply credentials that you are authorized to use. This mechanism applies to device SSH, NX-API and eAPI. [Meraki Dashboard](meraki.md) uses a separate scoped bearer credential.

Try **Routing demo** with **Include example account groups** selected. The [example inventory](../examples/accounts/inventory.json) uses three labels across four simulated devices. No username, key or network access is needed.

![Offline account groups and the separate counts for attempts, accepted logins and data gaps](accounts.png)

## Build the inventory

In the Windows launcher, choose **Build inventory**. Set **Account label** and **Login method** for each device. Save a new JSON file. The same optional columns work in a [CSV import](operator.md#create-an-inventory). These are RelayMap selection fields. They do not belong to a switch command or a vendor API payload.

| Local field | Meaning |
| --- | --- |
| `account` | A label of 1–48 ASCII letters, digits, hyphens or underscores beginning with a letter. Defaults to `default`. Use neutral labels, since the report, receipts and inventory retain them. |
| `auth_method` | `password` by default. `ssh_key` requires SSH and an explicit local OpenSSH identity file chosen during live review. |

Every occurrence of a label must use the same spelling and method. If two sets of targets require different logins, assign different labels. The only source of device-to-account assignments is the reviewed inventory. No host discovery result changes the selection. The editor rejects inline username, password, path and passphrase fields.

```json
{
  "devices": [
    {"name":"campus","host":"192.0.2.4","platform":"cisco_ios","datasets":["interfaces"],"account":"Campus","auth_method":"ssh_key"},
    {"name":"gateway","host":"192.0.2.5","platform":"cisco_nxos","datasets":["interfaces"],"account":"Gateway","auth_method":"password"}
  ]
}
```

These documentation addresses are examples only. The [IP Fabric device credential guide](https://docs.ipfabric.io/latest/IP_Fabric_Settings/Discovery_and_Snapshots/Discovery_Settings/device_credentials/) describes related use cases. RelayMap has its own design and does not implement a credential broker, alternate-account retries or storage of login secrets.

## Check the plan without connecting

```powershell
uv run --locked relaymap plan ..\inventory.json
uv run --locked relaymap preflight ..\inventory.json --known-hosts ..\known_hosts
```

For a fleet with a custom HTTPS trust chain, add `--ca-file PATH` to the preflight and collection commands. Keep inventories, keys, trust files and runs outside the public checkout.

The command returns local account counts and one trust status per device. It never asks for credentials or connects. Exit code 2 means at least one selected input needs attention. A file that cannot be read or that violates local file restrictions can instead produce an input error.

| Local result | What the check establishes |
| --- | --- |
| `trust_entry_present` | At least one usable known-host entry for the exact IP and port was found. Plain and OpenSSH hashed entries are accepted. A remote host key still needs to match during negotiation. |
| `no_known_hosts`, `unknown_host_key`, `invalid_known_hosts` | Missing file selection, missing matching key or invalid/conflicting trust material. Verify the correct key through a trusted channel before collecting. |
| `system_trust_selected`, `ca_file_loaded` | System trust was selected or a local PEM bundle could be loaded. Only a TLS handshake can verify the target certificate and IP. |
| `invalid_ca_file` | The supplied bundle could not be used. There is no automatic downgrade or trust bypass. |
| `retained` | A verified recovery already supplies this transaction. The current collection will not open a new session for this device. |

For SSH, port 22 uses the literal canonical inventory IP. Other ports require the OpenSSH form `[IP]:port`. The collector snapshots trust bytes before the run, indexes literal labels once and checks hashed entries against each requested target. It does not accept a key on first use. See [SSH session behavior](sessions.md) and [HTTPS transport evidence](vendor-api.md).

## Run an authorized collection

In **Live collection**, choose the approved inventory, local trust files and private output location. Review the trust status, targets and actual commands. A separate dialog appears for each active account. Enter the username and either a password or a local identity with its optional passphrase. **Cancel all** cancels the review before any connection. Only **Connect and collect** on the last group starts the run.

The following CLI invocation starts live collection for an inventory with named accounts or an SSH key. Do not supply `--username` in this mode. Use a terminal that supports hidden input. For a single unnamed password account keep the [original CLI syntax](../README.md#collect-over-ssh).

```powershell
uv run --locked relaymap collect ..\inventory.json --known-hosts ..\known_hosts --out ..\private-runs\new
```

The CLI asks once per selected group, including groups assigned to conditional targets. The username and path prompts are visible locally. Passwords and passphrases use a hidden prompt. Supply the unquoted path of the identity file when prompted. The selected key is loaded before collection and held for this run. Changing a path's contents during the run does not swap the key used by a later device. The CLI prints group labels and counts to standard error. Only the result goes to standard output.

- SSH submits one reviewed authentication method after host-key verification. A refusal ends that device's session. No SSH agent search, home-directory key search, credential rotation, interactive challenge, enable-mode negotiation or fallback to a different login is implemented.
- RelayMap reads a bounded, local, regular OpenSSH private-key file. Encrypted and unencrypted Ed25519, supported ECDSA and RSA keys of at least 2,048 bits are accepted. The size cap is 256 KiB. The [Cryptography loader](https://cryptography.io/en/stable/hazmat/primitives/asymmetric/serialization/) decodes the selected file. The [Paramiko key interface](https://docs.paramiko.org/en/stable/api/keys.html) and [transport authentication methods](https://docs.paramiko.org/en/stable/api/transport.html#paramiko.transport.Transport.auth_publickey) supply the signing session. Public-key files, certificates alone, unsupported formats and incorrect passphrases fail local preparation.
- NX-API and eAPI use the assigned password account on each HTTPS request. HTTPS credentials are sent after certificate verification. There is no key-based HTTP login.
- With [recovery and continuation](recovery.md), retained transactions do not contribute to the current attempts. No credential is requested for a group whose devices are all retained. The same inventory and account declarations must be supplied again.

## Interpret results and protect data

Open **Accounts** to review groups, then click one to inspect assigned devices. **Connections** shows individual outcomes and the selected method. `relaymap connections RUN` includes group counts for grouped snapshots. A successful connection does not guarantee that every requested command was available. Attempt counts refer to devices where connection work started, including failed connection attempts. An accepted result requires a recorded SSH login or verified API command result. File imports supply no login proof.

A changed label or method makes the two corresponding device observations incomparable. Different permissions can change visibility. A reused label alone cannot prove the same person, credential or permissions were used across runs. Retention also does not reauthenticate the earlier session.

The program does not write login inputs to the plan or session metadata. It drops responses that directly reflect the current password marker. A short or common password can also match ordinary text and cause a conservative refusal. The check cannot detect arbitrary encodings, transformations or unrelated secrets in device output. Raw captures, controller projections, reports and account labels can contain sensitive information. Store them in a protected local directory. Files are not encrypted by RelayMap, and Python does not provide a guarantee that all copies of a secret are erased from memory.

## Test boundary

Encrypted SSH sessions, key types and grouped HTTPS requests have been exercised on local simulators. Host-key mismatch, rejected authentication, interrupted work, conflicting trust entries, local file substitution and cancellation are covered by [wire tests](../tests/test_account_wire.py), [preflight checks](../tests/test_preflight.py) and [review tests](../tests/test_accounts.py). Real AAA, production key management, device releases and access privileges remain unverified.
