"""Bind independent saved snapshots and a reviewed local migration plan."""

from pathlib import Path

from .engine import verify
from .saved_diagnostic import _pin, _read_pinned
from .storage import local_folder, write_new_local_csv, write_new_local_html


_CSV_MAX = 512 << 10


def compare_saved_migration_plan(source, target, plan_file, *, source_expected, target_expected, expected_plan,
                                 csv_file=None, report=None):
    """Inspect declared source/target labels, with no implied move or authorization."""
    from .migration_worksheet import MAX_PLAN_BYTES, build_migration_worksheet, decode_migration_plan

    if csv_file is not None and report is not None:
        raise ValueError("choose only one new worksheet output at a time")
    left_pin = _pin(source_expected, "saved source snapshot")
    right_pin = _pin(target_expected, "saved target snapshot")
    plan_pin = _pin(expected_plan, "migration plan")
    plan = decode_migration_plan(_read_pinned(Path(plan_file), MAX_PLAN_BYTES, plan_pin, "migration plan"))
    if plan["source_snapshot_sha256"] != left_pin or plan["target_snapshot_sha256"] != right_pin:
        raise ValueError("the reviewed migration plan must name both exact role snapshot digests")
    left = local_folder(Path(source), strict=True)
    right = local_folder(Path(target), strict=True)
    left_snapshot = verify(left, expected=left_pin)
    right_snapshot = verify(right, expected=right_pin)
    result = {**build_migration_worksheet(left, left_snapshot, right, right_snapshot, plan),
              "plan_file_sha256": plan_pin}
    outside = "choose an output outside both original snapshot folders"
    if csv_file is not None:
        from .migration_worksheet_csv import render_migration_worksheet_csv

        write_new_local_csv(csv_file,render_migration_worksheet_csv(result),
                            source_folders=(left,right),limit=_CSV_MAX,outside_message=outside)
    if report is not None:
        from .migration_worksheet_report import render_migration_worksheet

        write_new_local_html(report,render_migration_worksheet(result),
                             source_folders=(left,right),limit=2 << 20,outside_message=outside)
    return result
