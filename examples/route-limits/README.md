# Route-limit simulation

This folder contains a RelayMap inventory and 11 local response files. It exercises 6 conditional routing tables on 3 fictional devices. The two BLUE tables are read. The other four selections remain unavailable. The missing AMBER VRF also withholds its summary. Five intentionally missing files are never opened.

Use `uv run --locked relaymap route-limits demo --out runs/limits`. In **Route limits**, select RED and choose **Open evidence**. The BGP count exceeds the limit. Compare BLUE at its exact limit. See the [collection guide](../../docs/route-limits.md) for the raw filenames, request syntax and checks.

## Provenance

The five count displays use published headings and synthetic values based on the [IOS and IOS XE](https://github.com/CiscoTestAutomation/genieparser/tree/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/tests/ShowIpRouteSummary/cli/equal), [NX-OS](https://github.com/CiscoTestAutomation/genieparser/tree/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/nxos/tests/ShowIpRouteSummary/cli/equal) and [IOS XR](https://github.com/CiscoTestAutomation/genieparser/tree/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxr/tests/ShowRouteSummary/cli/equal) examples from [Cisco Genie](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/LICENSE). No Cisco code is bundled. Names, counters, thresholds, selected rows and relationships in this simulation are fictional.

The source layouts of the other six files are described in the existing [VRF example](../routing/README.md) and [IOS XR example](../xr/README.md). The two inventory listings, two BLUE route displays and the spine interface table come from the edge and blue-gw examples. The XR interface table comes from the edge-01 example. These use formats from [NTC Templates 9.1.0](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/tests) under the [Apache license](../../third_party/ntc-templates/LICENSE) and [notice](../../third_party/ntc-templates/NOTICE).

All addresses are examples. Keep private files outside this folder. The Windows package and wheel include its contents.
