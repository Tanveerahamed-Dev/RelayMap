# Import a Cisco migration toolkit archive

Use a local copy of the completed device folders. Keep the original files and their sidecars together. The toolkit importer reads files offline and sends no commands.

1. Look for `device_info.json` and `command_index.json` in each device folder. Both are required. Preserve `_capture_meta.json` when present.
2. Point the toolkit input at the directory **containing** the device folders. Match each RelayMap inventory name to its folder. Confirm the device and management IP yourself. The toolkit index cannot validate that IP.
3. Choose `cisco_ios` for an archive marked `ios` or `cisco_nxos` for `nxos`. Check dataset errors before using the parsed tables.

For example, if `archives` contains the named device folders and `snapshot` is a new destination, run these from the RelayMap source directory.

```powershell
py -3.12 -m relaymap import inventory.json archives --toolkit --out snapshot
py -3.12 -m relaymap replay snapshot
```

Exit code 2 indicates gaps. Review the reported results even when a snapshot was produced.

Use an archive that includes the full-output indexes. A folder of text files alone lacks the metadata required for this importer. Do not manufacture missing indexes or hashes.

## Reading the results

| Reported condition | What to check |
| --- | --- |
| `missing_capture` | No exact command entry or capture file. An archive entry for `show interface status` does not match the IOS catalog entry `show interfaces status`. The importer leaves `ports` missing. |
| `send_failed` or `timing_fallback` | The archive records a failed read or a read without prompt confirmation. RelayMap withholds that capture. |
| `terminal_setup_failed` | Paging or width setup failed. RelayMap withholds all captures for that device. Any command-specific failure retains its own code. |
| `invalid_checksum`, `checksum_mismatch` or `size_mismatch` | Recover the original indexed capture. Redaction or a newline conversion may have changed the bytes. |
| `output_limit`, `invalid_utf8`, `empty_output` or `output_flag_mismatch` | The capture exceeds the requested limit, fails text validation, is blank or disagrees with the index. |
| Folder, file or index errors | Use a stable local copy with ordinary files and the original metadata. Verify the selected platform. |

## Evidence and limits

RelayMap compares the exact bytes against the indexed length and SHA-256 digest, then checks the index's output flag. Successful import only establishes consistency with the supplied index. It cannot establish archive authenticity, capture completeness, device identity or current state. An absent optional sidecar does not establish that the capture was free of errors. Snapshot processing timestamps describe the import.

Only filenames derived from the approved local catalog are opened. Historical absolute paths in metadata have no authority. Each metadata file is limited to 1 MiB. Duplicate keys, ambiguous filenames, hard-linked inputs, symbolic links and Windows directory junctions are rejected. The importer also rejects Windows network paths and [mapped network drives](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-getdrivetypew). Keep the directory stationary during import. The checks assume no concurrent hostile filesystem changes.

The automated tests use simulated archive folders to test exact command matching, verify checksums and file lengths, and distinguish failed captures from accepted ones. These tests do not establish coverage for other archives or qualification on a physical device.
