# Change lab

The [simulated reference CSV](reference/devices.csv) and [device excerpt](reference/core.json) exercise a separate, offline [IP Fabric comparison](../../docs/reference.md) against the before files. They contain fictional observations and deliberate differences. Neither file supplies collection targets.

Compare two simulated collections of the same six listed devices. The NX-OS core is the only seed. Its LLDP observations make three IOS switches, an EOS border device and a Junos router eligible in round two. The two input directories are independent. No device connections or credentials are needed.

From the repository root with the CLI installed, use unused output directories.

```powershell
relaymap import examples/lab/inventory.json examples/lab/before --out runs/before
relaymap import examples/lab/inventory.json examples/lab/after --out runs/after
relaymap changes runs/before runs/after
relaymap check runs/before examples/lab/checks.json
relaymap check runs/after examples/lab/checks.json
relaymap explain runs/before border-01 198.51.100.55
relaymap explain runs/after border-01 198.51.100.55
```

## Expected observations

| Question | Before | After |
| --- | --- | --- |
| How much was observed? | 51 of 51 datasets, 101 rows | 49 of 51 datasets, 97 rows |
| What happened to the BGP peer? | Border state is Estab, core reports seven prefixes | Border shows Active, core shows Idle. The numeric prefix condition is unknown on a text state. |
| Is the office network in the border's captured route table? | Its selected next hop is the core. The core reports a connected prefix. | No captured prefix matches. Actual delivery is unknown. |
| Where does MAC `0200.0000.0055` appear? | Core port Eth1/1 and floor-01 port Gi1/0/7 | Core port Eth1/2 and floor-02 port Gi1/0/7 |
| What evidence disappeared? | All five neighbor pairs are reciprocal | The lab's LLDP file and floor-03's ARP file are missing. The remaining core observation does not prove the lab link failed. |

Six datasets have changed rows. Only the ARP timer changes on the core. Two datasets lose coverage, and 42 are unchanged. Floor-02 illustrates a missing local port in LLDP detail corroborated by a unique literal neighbor and remote-port match in the LLDP summary. Both responses remain available.

The second import and comparison intentionally return code 2. A failed explicit condition returns code 3. The example is designed for evidence review. Device state and protocol fields are simulated using [attributed fixture formats](SOURCES.md).
