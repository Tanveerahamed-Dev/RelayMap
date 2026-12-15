# Inspect three synthetic Cisco health replies

In Windows choose **IOS health demo → Run example**. For a terminal run, start in the checkout root and use fresh output directories. These commands use the supplied text files. They never contact the documentation addresses.

```powershell
uv run --locked relaymap sources build --plan examples/ios-health/inventory.json --out runs/health-sources
uv run --locked relaymap import examples/ios-health/inventory.json examples/ios-health/responses --out runs/health
uv run --locked relaymap replay runs/health
Invoke-Item -LiteralPath .\runs\health\report.html
```

Expect three accepted requests and six rows. Compare **memory** across the three displayed pools. The processor row contains 1,000 total bytes, 400 used and 600 free. The small synthetic values make the arithmetic easy to check.

The asterisk in the **clock** reply is significant. The two **ntp** associations have different marks and octal reach. The second association reports a zero reach value. A historical field alone cannot show that a peer is currently unreachable.

For references, supported layouts and the meaning of the clock marker, see [IOS health](../../docs/ios-health.md).
