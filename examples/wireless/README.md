# Wireless campus simulation

This offline exercise joins evidence from a simulated Cisco AireOS controller, an HP ProCurve switch and a Cisco S300 switch. Run `uv run --locked relaymap wireless-demo --out runs/wireless` in the project root, or choose the wireless option in **Campus demo**.

1. Open **Explore wireless**. Select `theatre-03`. Inspect the AP row and image row. Both have the same name on `campus-air`. The wired table has one ARP observation and two MAC records, on `access-east` port 1 and `edge-west` port gi2. Both MAC entries remain visible.
2. Select **WLANs**. Staff maps to `staff_net` on VLAN 171. No exact match for `visitor_net` was captured. Neither result identifies which AP serves that network.
3. Open **Review** in Wireless. One AP lacks an exact image match, one image entry lacks an AP, one WLAN references an unobserved interface and port 4 has four inbound errors. The counters provide no rate.
4. Open **Topology**. The S300 was a listed non-seed. The ProCurve reported its management address, which activated the S300 in round two. Both switches report the same port pair. The controller reports a separate CDP neighbor outside the inventory.

All 24 captures parse to 55 records. Adjacency, reported VLANs and MAC matches are separate observations. The example does not establish connectivity or device compatibility.

## Sample origin

Headers, layouts, selected version strings and shortened excerpts are adapted from [NTC Templates 9.1.0 test files](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/tests) for `cisco_wlc_ssh`, `hp_procurve` and `cisco_s300`. [Cisco's controller VLAN guide](https://www.cisco.com/c/en/us/support/docs/wireless-mobility/wireless-vlan/68100-wlan-controllers-vlans.html) also illustrates the dynamic interface row. RelayMap changes names, addresses, serials, counts, durations and associations for simulation. These files are separate excerpts and do not assert a single real firmware or clock state. Read the [license](../../third_party/ntc-templates/LICENSE), [notice](../../third_party/ntc-templates/NOTICE) and [mapping limits](../../docs/expanded.md).

The `edge-west` version display follows the pinned NTC Templates Cisco S300 layout (`cisco_s300_show_version.textfsm`). Its software, boot and hardware versions, dates and times are authored fictional values, shared with the profile selection example. They exercise the parser and do not describe a Cisco release.
