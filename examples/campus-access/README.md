# Cisco campus access simulation

Use **Cisco access demo** in the Windows launcher or follow the [access guide](../../docs/campus-access.md). The exercise uses local files. Do not use its documentation addresses as live targets.

The controller reports five access points and four CDP neighbors. The first AP has consistent switch evidence. The second and third have conflicting connected and disabled states. A fourth refers to a listed switch without a qualifying discovery observation. The fifth has no matching neighbor. The four devices have ten available files and two deliberately skipped requests.

The access displays adapt the column layouts in the pinned public [IOS examples](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/cisco_ios) and [NX-OS disabled-port example](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/cisco_nxos/show_interface_status_err-disabled). Names, addresses, row selections, ports and counts have been changed for this simulation. Other tables use the [local change lab](../lab/README.md) with selected port descriptions changed. See the [NTC notice](../../third_party/ntc-templates/NOTICE) and [license](../../third_party/ntc-templates/LICENSE). These are test records without a physical installation or verified service outcome.
