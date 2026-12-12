# Routing demo

This offline exercise places the same IPv4 prefix in two routing instances. Run **Routing demo** in the operator window or use the command below in the repository root.

```powershell
uv run --locked relaymap routing-demo --out runs/routing
Invoke-Item -LiteralPath .\runs\routing\report.html
```

Exit code 2 is intentional. There are four simulated devices, 13 requested datasets and 12 usable results with 22 parsed rows. The edge lists BLUE and RED. The inventory also requests AMBER. No such VRF is observed, so the corresponding query is skipped. A zero route count would be misleading here.

1. Open **Routing tables**. Follow the prerequisite link for `edge` and BLUE. The VRF inventory explains why this request was eligible.
2. Click BLUE on `edge`. Enter `198.51.100.55` in **Destination** and click **Trace routes**. The next hop is `192.0.2.2`, which the captured interface tables associate with `blue-gw`.
3. Choose RED without changing the destination. The next hop changes to `192.0.2.3` and the candidate ends at `red-gw`. AMBER shows a missing prerequisite. These traces do not test connectivity.
4. Inspect `blue-gw` in **Devices**. Its discovery receipt refers to two BLUE routes in the earlier round. The separate `branch` device reports other next-hop IPs. They are outside the inventory and cannot start a session.
5. To inspect conditions, run `uv run --locked relaymap check runs/routing examples/routing/checks.json`. Expect two passes and one unknown. The unknown result covers the withheld AMBER request.

The [local inventory](inventory.json) and [conditions](checks.json) use RelayMap fields. The response files are original simulations with shortened and adapted lines from public NTC examples. Names, IP addresses, identifiers, routes and combinations were changed for this exercise. They do not represent live devices or a complete session.

| Source family | Public fixture directories |
| --- | --- |
| IOS | [VRF detail](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/cisco_ios/show_vrf_detail), [IPv4 routes](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/cisco_ios/show_ip_route) |
| NX-OS | [VRF inventory](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/cisco_nxos/show_vrf), [IPv4 interface status](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/cisco_nxos/show_ip_interface_vrf_all), [IPv4 routes](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/cisco_nxos/show_ip_route) |
| EOS | [VRF inventory](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/arista_eos/show_vrf), [IPv4 routes](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/arista_eos/show_ip_route) |

See the [NTC attribution](../../third_party/ntc-templates/NOTICE), [license](../../third_party/ntc-templates/LICENSE) and [routing-scope contract](../../docs/routing-scopes.md).
