"""Open an exact local APIC receipt without any acquisition or device session."""

from pathlib import Path

from . import apic_contract as api
from .apic_capture import PROJECTION_LIMIT
from .engine import digest, verify
from .inventory import checked_subdir, read_file
from .saved_diagnostic import _pin
from .storage import local_folder, local_output, write_new_local_html


def build_saved_apic_projection_receipt(folder, receipt_number, *, expected, object_number=None,
                                        original=None, report=None):
    """Read one projected receipt and the explicitly supplied original, if eligible."""
    from .apic_projection_receipt import inspect_apic_projection

    expected = _pin(expected, "saved APIC snapshot")
    if type(receipt_number) is not int or not 1 <= receipt_number <= len(api.PATHS):
        raise ValueError("APIC receipt position is outside the supported range")
    if object_number is not None and (type(object_number) is not int or not 1 <= object_number <= api.MAX_ROWS):
        raise ValueError("APIC object number is outside the supported range")
    root = local_folder(Path(folder), strict=True)
    snapshot = verify(root, expected=expected)
    journal, projection, source = None, None, None
    if (snapshot.get("provider") == api.PROVIDER and snapshot.get("schema") == api.SCHEMA
            and snapshot.get("contract") == api.CONTRACT and snapshot.get("source") in (api.EXPORT, api.FILES)):
        events = snapshot["apic"]["receipts"]
        if receipt_number <= len(events):
            event = events[receipt_number - 1]
            filename = f"{receipt_number}.json"
            journal = read_file(checked_subdir(root, "requests") / filename, 64 << 10)
            if event["projection_sha256"] is not None:
                projection = read_file(checked_subdir(root, "projections") / filename, PROJECTION_LIMIT)
                if len(projection) != event["stored_bytes"] or digest(projection) != event["projection_sha256"]:
                    raise ValueError("selected saved APIC projection changed after verification")
                if original is not None:
                    # Never open a file for a rejected, unvisited or unsupported
                    # receipt where no exact source digest exists.
                    source = read_file(local_output(Path(original)), api.CAPTURE_LIMIT)
    result = inspect_apic_projection(snapshot, receipt_number, expected=expected, object_number=object_number,
                                     receipt_body=journal, projection_body=projection, original_body=source,
                                     original_requested=original is not None)
    if report is not None:
        from .apic_projection_receipt_report import render_apic_projection_receipt

        write_new_local_html(
            report, render_apic_projection_receipt(result), source_folders=(root,), limit=512 << 10,
            outside_message="choose an APIC projection report outside its saved snapshot",
        )
    return result
