"""Open one already saved review and project only its selected topology questions."""

from pathlib import Path

from .evidence_review import _REVIEW_MAX, verify_saved_review
from .inventory import decode_json
from .saved_diagnostic import _pin, _read_pinned
from .storage import local_folder, write_new_local_html


def build_saved_topology(review, run, *, expected_review, expected, before=None, before_expected=None,
                         report=None):
    """Require independently pinned original inputs; never infer a graph from a device list."""
    from .saved_topology_projection import project_saved_topology

    review_pin = _pin(expected_review, "saved review")
    source_pin = _pin(expected, "saved snapshot")
    if (before is None) != (before_expected is None):
        raise ValueError("supply both the original baseline folder and its separate SHA-256")
    prior_pin = _pin(before_expected, "saved baseline") if before is not None else None
    target = local_folder(Path(review), strict=True)
    current = local_folder(Path(run), strict=True)
    prior = local_folder(Path(before), strict=True) if before is not None else None
    proof = verify_saved_review(target, current, before=prior, expected_review=review_pin, expected_run=source_pin,
                                expected_before=prior_pin)
    # Re-check the digest of the exact local bytes passed to the projection.
    # This prevents substituting the verified review by editing it after replay.
    request = decode_json(_read_pinned(target / "review.json", _REVIEW_MAX, review_pin, "verified saved review"))
    if (proof["integrity"] != "verified" or proof["review_sha256"] != review_pin
            or proof["run"] != request["run"] or proof["baseline"] != request["baseline"]):
        raise ValueError("verified topology input anchors do not match")
    result = project_saved_topology(request, review_sha256=review_pin)
    if report is not None:
        from .saved_topology_report import render_saved_topology

        origins = (target, current) if prior is None else (target, current, prior)
        write_new_local_html(report, render_saved_topology(result), source_folders=origins, limit=2 << 20,
                             outside_message="choose a topology report outside the saved review and original snapshots")
    return result
