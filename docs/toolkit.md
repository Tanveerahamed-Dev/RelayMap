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

The upstream [archive writer](https://github.com/Tanveerahamed-Dev/cisco-migration-assessment-toolkit/blob/c74afe8e3209e0af44c7b3d69076da5f834c47ff/COLLECT_PARSE_V3_23_0.py#L1274-L1398) creates the two indexes only with `archive_all_output=True`. The [default collection call](https://github.com/Tanveerahamed-Dev/cisco-migration-assessment-toolkit/blob/c74afe8e3209e0af44c7b3d69076da5f834c47ff/COLLECT_PARSE_V3_23_0.py#L4231-L4252) omits that argument. A folder of text files alone lacks the metadata required for this importer. Do not manufacture missing indexes or hashes.

## Reading the results

| Reported condition | What to check |
| --- | --- |
| `missing_capture` | No exact command entry or capture file. The toolkit [IOS list](https://github.com/Tanveerahamed-Dev/cisco-migration-assessment-toolkit/blob/c74afe8e3209e0af44c7b3d69076da5f834c47ff/COLLECT_PARSE_V3_23_0.py#L707-L720) uses `show interface status`. RelayMap IOS selects `show interfaces status`. The importer leaves `ports` missing in this case. |
| `send_failed` or `timing_fallback` | The [writer](https://github.com/Tanveerahamed-Dev/cisco-migration-assessment-toolkit/blob/c74afe8e3209e0af44c7b3d69076da5f834c47ff/COLLECT_PARSE_V3_23_0.py#L1321-L1336) recorded a failed read or a read without prompt confirmation. RelayMap withholds that capture. |
| `terminal_setup_failed` | Paging or width setup failed. RelayMap withholds all captures for that device. Any command-specific failure retains its own code. |
| `invalid_checksum`, `checksum_mismatch` or `size_mismatch` | Recover the original indexed capture. Redaction or a newline conversion may have changed the bytes. |
| `output_limit`, `invalid_utf8`, `empty_output` or `output_flag_mismatch` | The capture exceeds the requested limit, fails text validation, is blank or disagrees with the index. |
| Folder, file or index errors | Use a stable local copy with ordinary files and the original metadata. Verify the selected platform. |

## Evidence and limits

RelayMap compares the exact bytes against the indexed length and [SHA-256 digest](https://github.com/Tanveerahamed-Dev/cisco-migration-assessment-toolkit/blob/c74afe8e3209e0af44c7b3d69076da5f834c47ff/COLLECT_PARSE_V3_23_0.py#L1765-L1789) and checks the writer's output flag. Successful import only establishes consistency with the supplied index. It cannot establish archive authenticity, capture completeness, device identity or current state. The [optional sidecar](https://github.com/Tanveerahamed-Dev/cisco-migration-assessment-toolkit/blob/c74afe8e3209e0af44c7b3d69076da5f834c47ff/cisco_toolkit/capture_integrity.py#L23-L29) can be absent even when a defect occurred, since the writer tolerates sidecar write failures. Snapshot processing timestamps describe the import.

Only filenames derived from the approved local catalog are opened. Historical absolute paths in metadata have no authority. Each metadata file is limited to 1 MiB. Duplicate keys, ambiguous filenames, hard-linked inputs, symbolic links and Windows directory junctions are rejected. The importer also rejects Windows network paths and [mapped network drives](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-getdrivetypew). Keep the directory stationary during import. The checks assume no concurrent hostile filesystem changes.

The source review used commit `c74afe8e3209e0af44c7b3d69076da5f834c47ff` and the [two command lists](https://github.com/Tanveerahamed-Dev/cisco-migration-assessment-toolkit/blob/c74afe8e3209e0af44c7b3d69076da5f834c47ff/COLLECT_PARSE_V3_23_0.py#L608-L786) with the [SSH eligibility filter](https://github.com/Tanveerahamed-Dev/cisco-migration-assessment-toolkit/blob/c74afe8e3209e0af44c7b3d69076da5f834c47ff/COLLECT_PARSE_V3_23_0.py#L837-L886). A synthetic index with all 103 distinct eligible command names matched nine IOS and ten NX-OS datasets. The tests exercise index matching with simulated bytes. No production archive or physical switch was used.
