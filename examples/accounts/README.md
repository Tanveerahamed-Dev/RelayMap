# Offline account assignment exercise

The [local inventory](inventory.json) assigns the four simulated devices from the [routing demo](../routing/README.md) to three fictional labels. No credentials are included. The method describes the intended live selection only.

```powershell
uv run --locked relaymap routing-demo --accounts --out runs/groups
uv run --locked relaymap connections runs/groups
Invoke-Item -LiteralPath .\runs\groups\report.html
```

Both collector commands return 2 for the deliberately missing AMBER routing scope. Under **Accounts**, Campus has one planned SSH-key target, Gateways has two password targets and Branch has one SSH-key target. All attempts and logins remain zero for this file import.

Select **Gateways**, then **blue-gw**. The assignment, discovery trail and underlying routing row are separate pieces of evidence. Review [operator instructions and limits](../../docs/accounts.md) before using your own inventory. Never store passwords, private keys or access tokens in an inventory.
