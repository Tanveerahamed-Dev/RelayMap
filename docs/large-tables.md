# Large table storage and inspection

Version 0.3 keeps received response bodies in the same raw evidence layout. A successful ARP, MAC, IPv6 neighbor, route or route-detail result over 512 rows moves its parsed data into `tables/` as standard gzip-compressed JSON, up to 1,024 rows per file. The snapshot manifest records each file name, packed and unpacked sizes, SHA-256 digests, and record counts. Other tables stay inline.

Replay determines the expected pages from a fresh parse of the hashed responses and the reviewed dataset. It compares the decompressed contents with the regenerated data, then verifies the manifest and report. Paths are derived locally. A missing, substituted, truncated or appended page is a verification failure. Keep the entire run directory together.

## Inspect a table

From a verified run, request a range using a zero-based offset. Evidence links and search results number the first row as one.

```powershell
relaymap inspect RUN DEVICE mac --offset 1023 --limit 2
relaymap find RUN 0200.0000.0401 --offset 0 --limit 20
```

`inspect` reports the table count, returned rows and the next offset. `find` counts every hit and returns a page. A full IPv4, IPv6 or MAC query is matched as an address. Other text uses case-insensitive substring matching. `--raw-out NEW_FILE` on `inspect` writes the complete stored response bytes after checking the digest. This option can expose confidential network data. Only choose a new, private local file.

From a device's HTML evidence panel, expand **Verify a raw response file**, then select the indicated local `.bin` file. A browser with Web Crypto displays at most the first 64 KiB after confirming the full file's SHA-256. Neither the file nor a credential is sent anywhere.

## Capacity limits

The collector stores large tables on disk after parsing an individual response. Per-response parsing still needs memory for that response. Concurrent workers, detailed interface tables, comparisons, normalized data and browser rendering can consume additional memory. The default response bound is 4 MiB. Individual gzip pages allow at most 8 MiB of uncompressed payload. The snapshot metadata and inline rows remain capped at 128 MiB. A single report can include up to 256 MiB of uncompressed paged content across its selected runs. A larger comparison may require separate views or a smaller approved inventory.

The self-contained report includes the full compressed pages. On opening a large report, a modern browser's `DecompressionStream` decodes them locally and checks page length and row counts. The browser must hold all displayed tables in memory. If decoding fails the workspace will not open as if it were complete. Use the CLI for bounded row selection and authoritative replay.

## Offline workload

The optional [capacity exercise](../tests/check_capacity.py) uses an attributed demo row, generates distinct locally administered MAC addresses, and prevents device I/O. It needs `psutil`. With Playwright and Chromium available, [the browser check](../tests/check_capacity_browser.py) verifies values on both sides of a page boundary, evidence inspection and exact endpoint lookup.

```powershell
uv run --with psutil python -m tests.check_capacity --devices 12 --rows 2500 --out runs/capacity
uv run --with playwright python tests/check_capacity_browser.py runs/capacity 30000
```

In one larger Windows simulation, 96 logical devices produced 1,152,000 distinct MAC rows and 1,536 other rows. The measurement included parsing, disk writes, HTML generation and replay, followed by enumeration of every MAC. It used repeated table shapes and synthetic addresses. It does not establish physical-device throughput, network latency, browser memory or a supported production fleet size.
