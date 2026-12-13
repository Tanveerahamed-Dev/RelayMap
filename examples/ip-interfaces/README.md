# Cisco interface comparison

All inputs are local simulations. Address values come from documentation networks. The two IOS display formats follow the [pinned NTC IP examples](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/cisco_ios/show_ip_interface) and [VRF membership examples](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/cisco_ios/show_ip_vrf_interfaces). Lines were selected and data values were changed for a small, controlled exercise. The Nexus body is the unchanged simulated [BLUE gateway input](../routing/responses/blue-gw/ip_interfaces.txt).

The two Vlan20 observations agree on BLUE and the primary address. The Vlan21 observations disagree on the VRF, primary address and protocol state. Tunnel5001 reports BLUE in a tunnel label. That label cannot establish interface membership. Tunnel0 is unnumbered. Its borrowed address is not assigned to that port. The two Nexus observations have no separate membership list in this exercise.

See [the operator guide](../../docs/ip-interfaces.md).
