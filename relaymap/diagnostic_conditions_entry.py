"""Pin declared conditions before rebuilding any local diagnostic evidence."""

from pathlib import Path

from .diagnostic_expectations import MAX_CONDITIONS_BYTES, decode_saved_conditions, evaluate_saved_conditions
from .engine import verify
from .saved_diagnostic import _assemble, _pin, _read_acl, _read_pinned, _read_question, build_saved_diagnostic
from .storage import local_folder


def check_saved_diagnostic_conditions(run, request, conditions, *, expected, expected_request, expected_conditions,
                                      acl_display=None, expected_acl=None):
    rule_pin = _pin(expected_conditions, "saved condition set")
    request_pin = _pin(expected_request, "diagnostic request")
    spec = decode_saved_conditions(_read_pinned(Path(conditions), MAX_CONDITIONS_BYTES, rule_pin, "condition set"))
    if spec["diagnostic_request_sha256"] != request_pin:
        raise ValueError("condition set does not match the pinned diagnostic request SHA-256")
    view = build_saved_diagnostic(run, request, expected=expected, expected_request=request_pin,
                                  acl_display=acl_display, expected_acl=expected_acl)
    answer = evaluate_saved_conditions(view, spec)
    return {**answer, "conditions_file_sha256": rule_pin, "independent_acl_display_sha256": view["acl_display_sha256"]}


def compare_saved_diagnostic_conditions(before, after, request, conditions, *, before_expected, after_expected,
                                        expected_request, expected_conditions, acl_display=None, expected_acl=None):
    """Compare one explicitly selected bounded question/condition set on two pinned saved runs."""
    from .diagnostic_condition_comparison import compare_diagnostic_conditions

    before_pin = _pin(before_expected, "before saved snapshot")
    after_pin = _pin(after_expected, "after saved snapshot")
    rule_pin = _pin(expected_conditions, "saved condition set")
    manifest, request_pin = _read_question(request, expected_request, acl_display, expected_acl)
    spec = decode_saved_conditions(_read_pinned(Path(conditions), MAX_CONDITIONS_BYTES, rule_pin, "condition set"))
    if spec["diagnostic_request_sha256"] != request_pin:
        raise ValueError("condition set does not match the pinned diagnostic request SHA-256")
    left, right = (local_folder(Path(folder), strict=True) for folder in (before, after))
    # Independently verify both integrity anchors before computing a derived
    # result. Use one question and one optional ACL read for both sides.
    first, second = verify(left, expected=before_pin), verify(right, expected=after_pin)
    body, acl_pin = _read_acl(acl_display, expected_acl)
    before_view = _assemble(left, first, manifest, before_pin, request_pin, body, acl_pin)
    after_view = _assemble(right, second, manifest, after_pin, request_pin, body, acl_pin)
    result = compare_diagnostic_conditions(first, before_view, second, after_view, spec)
    return {**result, "conditions_file_sha256": rule_pin}
