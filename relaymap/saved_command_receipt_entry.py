"""Bind selected installed catalog metadata to one pinned saved Files receipt."""

from pathlib import Path

from .engine import digest, verify
from .inventory import checked_subdir, read_file
from .saved_diagnostic import _pin
from .storage import local_folder, write_new_local_html


def inspect_verified_saved_command(root, snapshot, device, dataset, *, expected, native_row=None):
    """Inspect after caller verified the local snapshot against the exact pin."""
    from .saved_command_receipt import inspect_saved_command

    result = {
        **inspect_saved_command(snapshot, device, dataset, native_row=native_row),
        "snapshot_sha256": expected,
    }
    saved = result["saved_result"]
    if saved is not None and saved["raw_sha256"] is not None:
        raw = checked_subdir(root, "raw")
        original = raw / f"{saved['device_index']}-{dataset}.bin"
        if digest(read_file(original, snapshot["max_bytes"])) != saved["raw_sha256"]:
            raise ValueError("selected saved response changed after verification")
    return result


def build_saved_command_receipt(folder, device, dataset, *, expected, native_row=None, report=None):
    """Replay the exact reviewed snapshot, then inspect one selected result."""
    from .saved_command_receipt import _selection

    expected = _pin(expected, "saved snapshot")
    _selection(device, dataset, native_row)
    root = local_folder(Path(folder), strict=True)
    snapshot = verify(root, expected=expected)
    result = inspect_verified_saved_command(root, snapshot, device, dataset, expected=expected,
                                            native_row=native_row)
    if report is not None:
        from .saved_command_receipt_report import render_saved_command_receipt

        write_new_local_html(
            report, render_saved_command_receipt(result),
            source_folders=(root,), limit=512 << 10,
            outside_message="choose a receipt report outside the original snapshot",
        )
    return result
