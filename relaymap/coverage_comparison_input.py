"""Load two independently pinned saved runs for one reviewed coverage comparison."""

from pathlib import Path
import json
import re

from .coverage_comparison import compare_reviewed_coverage
from .coverage_census import _review
from .engine import digest, verify
from .inventory import read_file
from .storage import local_output, write_new_local_html


_SHA = re.compile(r"[0-9a-f]{64}")


def _pin(value, name):
    if not isinstance(value, str) or not _SHA.fullmatch(value):
        raise ValueError(f"provide the exact lowercase SHA-256 for {name}")


def _unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate coverage requirements JSON key")
    return obj


def _bad_number(_):
    raise ValueError("coverage requirements must use valid JSON numbers")


def compare_pinned_coverage(before, after, requirements_file, *, before_expected, after_expected,
                            expected_requirements=None, expected_requirements_file=None, report=None):
    _pin(before_expected, "the first snapshot")
    _pin(after_expected, "the second snapshot")
    if expected_requirements is not None:
        _pin(expected_requirements, "the reviewed requirements")
    if expected_requirements_file is not None:
        _pin(expected_requirements_file, "the requirements file")
    data = read_file(local_output(Path(requirements_file)), 64 << 10)
    file_sha = digest(data)
    if expected_requirements_file is not None and file_sha != expected_requirements_file:
        raise ValueError("coverage requirements file digest mismatch")
    try:
        manifest = json.loads(data.decode("utf-8-sig"), object_pairs_hook=_unique, parse_constant=_bad_number)
    except (UnicodeError, json.JSONDecodeError, RecursionError):
        raise ValueError("invalid coverage requirements JSON") from None
    if (type(manifest) is not dict or manifest.keys() != {"schema", "requirements"}
            or type(manifest["schema"]) is not int or manifest["schema"] != 1):
        raise ValueError("use a version 1 coverage census requirements file")
    reviewed, canonical = _review(manifest["requirements"])
    if expected_requirements is not None and canonical != expected_requirements:
        raise ValueError("reviewed coverage requirements digest mismatch")
    a, b = verify(before, expected=before_expected), verify(after, expected=after_expected)
    view = compare_reviewed_coverage(a, b, reviewed)
    result = {**view, "input_pins": {
        "before_sha256": before_expected, "after_sha256": after_expected,
        "requirements_file_sha256": file_sha, "expected_requirements_checked": expected_requirements is not None,
        "expected_requirements_file_checked": expected_requirements_file is not None,
    }}

    if report is not None:
        from .coverage_change_report import render_coverage_comparison
        write_new_local_html(report, render_coverage_comparison(result), source_folders=(before, after), limit=2 << 20,
                             outside_message="save the coverage report outside both original snapshots")
    return result
