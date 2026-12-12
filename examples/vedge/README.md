# Two Viptela display layouts

The [inventory](inventory.json) is a simulation with documentation addresses and synthetic identities. The first reporting device uses the reviewed Cisco display format. The second uses the indexed format in the pinned parser examples. Its actual platform role is unknown. No controller service is required.

| Inspect | Expected result |
| --- | --- |
| branch-01 | One OMP peer at 203.0.113.100 has two control records. Their local colors are mpls and lte. No overlay ID is reported. |
| record-02 | The records for 203.0.113.12 disagree on site ID. The OMP entry for 203.0.113.14 lacks a control observation. |
| floor-01 | The approved address appears in both VPN 10 and 20. Only the VPN 10 row activates this inventory entry. |
| floor-02 | The address appears only in VPN 20. The plan permits VPN 10 only. No file is read for this target. |

Run `relaymap vedge-demo --out runs/vedge` and open **SD-WAN** in the report. The nine read responses contain 25 rows, including one switch identification record. The tenth selection is deliberately skipped. The [operator guide](../../docs/vedge.md) covers field evidence and limitations.
