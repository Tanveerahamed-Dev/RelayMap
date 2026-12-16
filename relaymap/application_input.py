"""Check explicit local snapshot, service declaration and review inputs."""

from pathlib import Path
import re

from .application_evidence import explain_application_evidence
from .engine import digest, verify
from .inventory import decode_json, read_file
from .storage import local_output, write_new_local_html


_BINDINGS_MAX = 64 << 10
_QUESTION_MAX = 8 << 10
_SHA = re.compile(r"[0-9a-f]{64}")


def _pin(value, label):
    if not isinstance(value, str) or not _SHA.fullmatch(value):
        raise ValueError(f"use an exact lowercase SHA-256 for {label}")
    return value


def _read(path, limit, label, expected=None):
    data = read_file(local_output(Path(path)), limit)
    sha = digest(data)
    if expected is not None and sha != expected:
        raise ValueError(f"{label} digest mismatch")
    return decode_json(data), sha


def explain_saved_application(root, bindings_file, question_file, *,
                              expected, expected_bindings, expected_question=None, report=None):
    """The two required external pins do not authenticate a declared workload."""
    _pin(expected, "the selected snapshot")
    _pin(expected_bindings, "the declared bindings file")
    if expected_question is not None:
        _pin(expected_question, "the application question file")
    bindings, bindings_sha = _read(bindings_file, _BINDINGS_MAX, "application bindings", expected_bindings)
    query, question_sha = _read(question_file, _QUESTION_MAX, "application question", expected_question)
    required = {"schema", "selection", "source"}
    if (type(query) is not dict or not required <= query.keys() <= required | {"max_hops"}
            or type(query["schema"]) is not int or query["schema"] != 1):
        raise ValueError("use a version 1 application question with selection and source")
    snapshot = verify(root, expected=expected)
    result = explain_application_evidence(snapshot, bindings, query["selection"], query["source"],
                                          max_hops=query.get("max_hops", 16))
    result = {**result, "input_pins": {
        "snapshot_sha256": expected, "expected_snapshot_checked": True,
        "bindings_file_sha256": bindings_sha, "expected_bindings_checked": True,
        "question_file_sha256": question_sha, "expected_question_checked": expected_question is not None,
    }}

    if report is not None:
        from .application_report import render_application_report
        write_new_local_html(report, render_application_report(result), source_folders=(root,),
                             limit=512 << 10, outside_message="save the application report outside the input snapshot")
    return result
