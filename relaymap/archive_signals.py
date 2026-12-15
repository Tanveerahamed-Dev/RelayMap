"""Account for unbound replies without retaining unknown commands or reply text.

This is a triage screen. A nonempty frame is never a successful parse.
"""

import re

from . import recorded_outcomes
from .archive_reader import sha
from .catalog import _REJECTION, PAGER
from .inventory import PAGING

# Exact saved initialization probe. The matching task has its own role, even
# on an image where the base of the expression resembles a version request.
_PROBE = "620877bca7a63aff3bd949361d5c64f18a6cb620c7a73382ccd4aca3d5b7554c"
_IOS = ("cisco@ios", "cisco@ios-xe")
_CTRL = re.compile(rb"[\x00-\x08\x0b-\x1f\x7f]")
_UNSUPPORTED = re.compile(r"[\x80-\x9f\u2028\u2029]")
ROLES = (
    "reported_error",
    "delivery_unknown",
    "unconfirmed_frame",
    "session_setup",
    "capability_probe",
    "blank",
    "terminal_control",
    "diagnostic_marker",
    "flow_export_disabled",
    "nonempty",
)


def screen(family, profile, name, error, body):
    """One disposition per unbound attempt. Prioritize delivery and boundaries."""
    if error in ("reported_error", "delivery_unknown"):
        return error
    if error not in (None, "empty_output") or body is None:
        return "unconfirmed_frame"
    if name == PAGING.get(profile):
        return "session_setup"
    if family in _IOS and sha(name.encode("utf-8")) == _PROBE:
        return "capability_probe"
    # Consume known line endings once. A second replacement could collapse
    # an additional bare carriage return into a valid-looking boundary.
    body = re.sub(rb"\r{1,2}\n", b"\n", body)
    if not body.strip(b" \t\n"):
        return "blank"
    if _CTRL.search(body) or PAGER.search(body):
        return "terminal_control"
    try:
        text = body.decode("utf-8")
    except UnicodeError:
        return "terminal_control"
    if _UNSUPPORTED.search(text):
        return "terminal_control"
    if _REJECTION.search(text):
        return "diagnostic_marker"
    if recorded_outcomes.disabled_export(family, name, text):
        return "flow_export_disabled"
    return "nonempty"
