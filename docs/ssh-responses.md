# SSH response boundaries

A line in a command response can look like the device prompt. The collector waits for silence after a matching prompt before it accepts the response. A short pause can make that decision premature. A longer wait adds latency to every completed command.

Version 0.22 changes the default command prompt wait from 100 to 500 milliseconds. Login keeps its previous prompt handling. These are RelayMap controls. IP Fabric also [documents separate login and response limits](https://docs.ipfabric.io/latest/IP_Fabric_Settings/Discovery_and_Snapshots/Discovery_Settings/advanced_cli/). No exact match to its implementation is assumed.

## Settings

In **Live collection → SSH timing**, choose a total response deadline, optional maximum silence, and prompt wait. **Use defaults** resets the form. Check the values again in the connection review. HTTPS requests, SSH login and local file imports are separate.

| RelayMap CLI option | Default and limits | Effect |
| --- | --- | --- |
| `--timeout` | 20 seconds, 1–600 | Existing per-exchange deadline, also used as the SSH login limit unless specified separately. |
| `--login-timeout` | Same as `--timeout`, 1–600 seconds | Time allowed for SSH connection, authentication, terminal setup and the first login prompt. |
| `--ssh-response-seconds` | Same as `--timeout`, explicit values 1–10,800 seconds | A hard limit on each SSH command, including any approved paging setup. Receiving more data never restarts this timer. |
| `--ssh-idle-ms` | Unset | Maximum silence before the first received data or between reads, in milliseconds. Choose at least the prompt wait and at most the total response duration. |
| `--ssh-quiet-ms` | 500 ms, 100–5,000 | Silence required after a recognized command prompt. Must be shorter than the total response limit. |

For an offline plan check, try the example below. The time values are illustrative. Select values suitable for your equipment and authorized maintenance window. No device is contacted.

```powershell
uv run --locked relaymap plan examples/lab/inventory.json --ssh-idle-ms 2200 --ssh-response-seconds 90 --ssh-quiet-ms 650
```

For a real collection, repeat the selected timing options during preflight and collection. Use the [normal inventory, access and trust procedures](operator.md). A plan preview alone does not set subsequent CLI invocations. Settings apply only to SSH targets in the current run. Unselected commands, alternate transports and credential retries are never added.

## Inspect locally

The [loopback trial](../tests/ssh_samples.py) starts one temporary server at a time on `127.0.0.1`, creates an ephemeral host key, and pins it for that simulation. It uses responses adapted from the [campus lab](../examples/lab/README.md). No customer input is needed.

```powershell
uv run --locked python -m tests.ssh_samples runs/ssh
uv run --locked relaymap ssh-reads runs/ssh/idle
uv run --locked relaymap ssh-reads runs/ssh/deadline --device loopback
uv run --locked relaymap timings runs/ssh/idle --device loopback --dataset version
Invoke-Item -LiteralPath .\runs\ssh\comparison\report.html
```

Open **SSH responses**. Filter by **Output resumed** and inspect the version response. Choose **Collection evidence** to verify the original body with its recorded hash. The timer and delivery observations are local measurements, separate from TextFSM parsing. The review returns code 2 when a response resumed after a possible prompt, a selection was unavailable, earlier transactions are present or there are no measurements.

![SSH responses in the simulated idle-timeout run](ssh-responses.png)

| Display | Interpretation |
| --- | --- |
| Buffered bytes | Bytes accepted into the bounded SSH response buffer, which can include an echo and prompt. A chunk that would exceed the byte cap is rejected. |
| Body bytes | Complete response after removal of the matching prompt and exact leading echo. No partial body is published on timeout. |
| First data | Elapsed time from the beginning of the receive step to its first data. The first read can be the command echo. |
| Longest gap | Longest measured time between successive local data reads. One chunk supplies no inter-read gap. This value can include network, device and host scheduling delays. |
| Output resumed | Additional non-whitespace bytes arrived after a possible prompt. Inspect the captured response before relying on it. |
| Idle timeout | The optional silence limit expired. The collector terminated that session. |
| Total timeout | The absolute deadline expired, including when a device continued sending data or the remaining time could not accommodate the prompt wait. |
| Not sent | No command was dispatched for this selection. There is no invented zero-byte reading. |

A failed or interrupted exchange can lack readings. Login, setup and HTTPS traffic are excluded from the SSH dataset totals. A response that reflects the password marker is discarded together with its measurement. Retained and recovered observations keep their original policy where available and are excluded from current totals. Replay checks field shape, time bounds, payload length, source digest and policy consistency. It cannot independently remeasure a past delay.

## Measured limitation

In a controlled reproduction, a simulated version response contained a matching prompt-like line and a 300 ms pause. The earlier 100 ms policy returned 133 of 309 bytes. The 500 ms policy retained all 309 bytes. Six separate intact exchanges had local median times of 113.2 ms and 516.2 ms respectively. These are observations on one loopback fixture. No fleet performance estimate follows.

A prompt-like line followed by silence longer than the selected wait may still truncate a response. Prompt recognition cannot prove command completion on every device. Use a documented structured transport when it is available and approved, and verify suspicious responses against independent evidence. A timeout provides no conclusion about device health or whether a partially sent command executed.
